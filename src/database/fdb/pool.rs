use crossbeam::queue::ArrayQueue;
use std::{cell::UnsafeCell, fmt, num::NonZeroU64, sync::Arc};

#[cfg(feature = "rt-tokio")]
use tokio::{sync::Semaphore, time};

#[cfg(feature = "rt-may")]
use may::coroutine;

/// Your FDB handle type (adapt the path to your project)
use crate::database::fdb::db::{FDB, FDBOptions};

/// Internal storage: fixed slots + free-list of indices
struct PoolInner<T> {
    slots: Box<[UnsafeCell<T>]>,
    freelist: ArrayQueue<usize>,
    /// One permit per free slot. Async waiters queue on it, so every returned
    /// slot reaches a waiter; a waiter cannot miss a release that happens
    /// between its failed check and its wait.
    #[cfg(feature = "rt-tokio")]
    permits: Semaphore,
}

// SAFETY: sending the pool to another thread moves the owned `T`s, so `T: Send`.
unsafe impl<T: Send> Send for PoolInner<T> {}
// SAFETY: sharing `&PoolInner` lets threads concurrently acquire distinct loans
unsafe impl<T: Send + Sync> Sync for PoolInner<T> {}

/// Zero-copy guard
pub struct Loan<'a, T> {
    inner: &'a PoolInner<T>,
    idx: usize,
}

impl<'a, T> Loan<'a, T> {
    #[inline]
    fn get_mut(&mut self) -> &mut T {
        // SAFETY: unique access guaranteed by free-list protocol
        unsafe { &mut *self.inner.slots[self.idx].get() }
    }
}
impl<'a, T> std::ops::Deref for Loan<'a, T> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: unique access while loan is alive, but here shared ref is fine
        unsafe { &*self.inner.slots[self.idx].get() }
    }
}
impl<'a, T> std::ops::DerefMut for Loan<'a, T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.get_mut()
    }
}
impl<'a, T> Drop for Loan<'a, T> {
    fn drop(&mut self) {
        // Return the index before its permit, so a waiter holding a permit
        // always finds a free index. The queue holds every slot index, so this
        // cannot overflow.
        let _ = self.inner.freelist.push(self.idx);

        #[cfg(feature = "rt-tokio")]
        self.inner.permits.add_permits(1);
    }
}

impl<'a, T> fmt::Debug for Loan<'a, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Loan").field("idx", &self.idx).finish()
    }
}

/// The pool itself (generic)
struct Pool<T> {
    inner: Arc<PoolInner<T>>,
}

// Manual `Clone`: the pool is just a shared handle (`Arc`), so cloning bumps the
// refcount and does not require `T: Clone`.
impl<T> Clone for Pool<T> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<T> Pool<T> {
    /// Build a pool with size
    fn new_with<F>(size: NonZeroU64, mut init: F) -> std::io::Result<Self>
    where
        F: FnMut(usize) -> std::io::Result<T>,
    {
        let n = size.get() as usize;
        // init slots
        let mut vec = Vec::with_capacity(n);
        for i in 0..n {
            vec.push(UnsafeCell::new(init(i)?));
        }
        let slots = vec.into_boxed_slice();

        // free-list initially contains all indices
        let freelist = ArrayQueue::new(n);
        for i in 0..n {
            // capacity is exactly n; this cannot fail
            freelist
                .push(i)
                .map_err(|_| std::io::Error::other("FDB pool free list is full"))?;
        }

        Ok(Self {
            inner: Arc::new(PoolInner {
                slots,
                freelist,
                #[cfg(feature = "rt-tokio")]
                permits: Semaphore::new(n),
            }),
        })
    }

    /// Try to acquire immediately (non-blocking). Returns `None` if empty.
    #[inline]
    fn try_acquire(&self) -> Option<Loan<'_, T>> {
        #[cfg(feature = "rt-tokio")]
        self.inner.permits.try_acquire().ok()?.forget();
        self.pop_slot()
    }

    /// The error of a loan that waited `timeout` without a free handle.
    #[cfg(any(
        feature = "rt-may",
        feature = "rt-tokio",
        all(feature = "rt-glommio", target_os = "linux")
    ))]
    fn loan_timeout_error(&self, timeout: std::time::Duration) -> std::io::Error {
        std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            format!(
                "timed out after {timeout:?} waiting for a free FDB pool handle: all {} handles \
                 are loaned out (raise the pool size or the loan timeout)",
                self.inner.slots.len()
            ),
        )
    }

    /// Take a free index for a caller that already holds its permit.
    fn pop_slot(&self) -> Option<Loan<'_, T>> {
        let loan = self.inner.freelist.pop().map(|idx| Loan {
            inner: &self.inner,
            idx,
        });
        // Unreachable while permits never exceed free indices; give the permit
        // back rather than leak a slot.
        #[cfg(feature = "rt-tokio")]
        if loan.is_none() {
            self.inner.permits.add_permits(1);
        }
        loan
    }

    /// Blocking acquire with timeout
    #[cfg(feature = "rt-may")]
    fn acquire_blocking(&self, timeout: std::time::Duration) -> std::io::Result<Loan<'_, T>> {
        if let Some(loan) = self.try_acquire() {
            return Ok(loan);
        }
        let start = std::time::Instant::now();
        // exponential backoff in microseconds
        let mut backoff = 10u64; // μs
        loop {
            if let Some(loan) = self.try_acquire() {
                return Ok(loan);
            }
            if start.elapsed() >= timeout {
                return Err(self.loan_timeout_error(timeout));
            }
            // yield/sleep cooperatively
            coroutine::yield_now();
            // short sleep after a few spins
            if backoff < 2000 {
                coroutine::sleep(std::time::Duration::from_micros(backoff));
                backoff = (backoff * 2).min(2000);
            }
        }
    }

    /// Async acquire with timeout. Waiters are served in FIFO order.
    #[cfg(feature = "rt-tokio")]
    async fn acquire(&self, timeout: std::time::Duration) -> std::io::Result<Loan<'_, T>> {
        // Fast path, without arming a timer.
        if let Some(loan) = self.try_acquire() {
            return Ok(loan);
        }

        match time::timeout(timeout, self.inner.permits.acquire()).await {
            Ok(Ok(permit)) => permit.forget(),
            Ok(Err(_closed)) => return Err(std::io::Error::other("FDB pool is closed")),
            Err(_) => return Err(self.loan_timeout_error(timeout)),
        }
        self.pop_slot()
            .ok_or_else(|| std::io::Error::other("FDB pool free list lost a slot"))
    }

    /// Async acquire with timeout for glommio, which has no tokio timer:
    /// poll the free list with a short cooperative backoff.
    #[cfg(all(feature = "rt-glommio", target_os = "linux"))]
    async fn acquire_glommio(&self, timeout: std::time::Duration) -> std::io::Result<Loan<'_, T>> {
        let start = std::time::Instant::now();
        let mut backoff = std::time::Duration::from_micros(50);
        loop {
            if let Some(loan) = self.try_acquire() {
                return Ok(loan);
            }
            if start.elapsed() >= timeout {
                return Err(self.loan_timeout_error(timeout));
            }
            glommio::timer::sleep(backoff).await;
            backoff = (backoff * 2).min(std::time::Duration::from_millis(2));
        }
    }
}

/// A fixed pool of FDB database handles, loaned out one per operation.
///
/// Trade-offs to keep in mind:
/// - FoundationDB recommends one `FDBDatabase` handle per process: a handle
///   is thread-safe and multiplexes any number of concurrent transactions over
///   the single network thread. Several handles add client-side state and
///   connections without adding throughput. A pool size of 1 shared by all
///   tasks is valid as long as loans are short.
/// - A loan is held for the whole operation (e.g. a cache `set` keeps its
///   handle until the commit and any retries finish), so the pool size is a
///   hard cap on concurrent operations. Callers beyond it wait up to their
///   loan timeout and then fail with `ErrorKind::TimedOut` and a message that
///   names the pool size.
#[derive(Clone)]
pub struct FDBPool {
    pool: Pool<FDB>,
}

impl FDBPool {
    /// Build an FDB pool by opening `pool_size` FDB handles up-front, with the
    /// default transaction timeout and retry limit (see [`FDBOptions`]).
    pub fn new(cluster_path: String, pool_size: NonZeroU64) -> std::io::Result<Self> {
        Self::with_options(cluster_path, pool_size, FDBOptions::default())
    }

    /// Build an FDB pool whose handles create transactions with `options`.
    pub fn with_options(
        cluster_path: String,
        pool_size: NonZeroU64,
        options: FDBOptions,
    ) -> std::io::Result<Self> {
        let pool = Pool::new_with(pool_size, |_i| {
            // Open one FDB handle per slot
            FDB::with_options(&cluster_path, &options)
        })?;
        Ok(Self { pool })
    }

    /// Non-blocking try-acquire. Returns None if pool is empty.
    pub fn try_loan(&self) -> Option<Loan<'_, FDB>> {
        self.pool.try_acquire()
    }

    /// blocking loan with timeout
    #[cfg(feature = "rt-may")]
    pub fn loan_blocking(&self, timeout: std::time::Duration) -> std::io::Result<Loan<'_, FDB>> {
        self.pool.acquire_blocking(timeout)
    }

    /// async loan with timeout
    #[cfg(feature = "rt-tokio")]
    pub async fn loan(&self, timeout: std::time::Duration) -> std::io::Result<Loan<'_, FDB>> {
        self.pool.acquire(timeout).await
    }

    /// async loan with timeout on a glommio executor
    #[cfg(all(feature = "rt-glommio", target_os = "linux"))]
    pub async fn loan_glommio(
        &self,
        timeout: std::time::Duration,
    ) -> std::io::Result<Loan<'_, FDB>> {
        self.pool.acquire_glommio(timeout).await
    }

    /// loan fdb connection (immutable)
    #[cfg(feature = "rt-may")]
    pub fn with_loan<R, F: FnOnce(&FDB) -> R>(
        &self,
        timeout: std::time::Duration,
        f: F,
    ) -> std::io::Result<R> {
        let loan = self.loan_blocking(timeout)?;
        Ok(f(&loan))
    }

    /// loan fdb connection (mutable)
    #[cfg(feature = "rt-may")]
    pub fn with_loan_mut<R, F: FnOnce(&mut FDB) -> R>(
        &self,
        timeout: std::time::Duration,
        f: F,
    ) -> std::io::Result<R> {
        let mut loan = self.loan_blocking(timeout)?;
        Ok(f(&mut loan))
    }

    /// Async loan with timeout (immutable)
    #[cfg(feature = "rt-tokio")]
    pub async fn with_loan_async<R, Fut, F>(
        &self,
        timeout: std::time::Duration,
        f: F,
    ) -> std::io::Result<R>
    where
        F: for<'a> FnOnce(&'a FDB) -> Fut,
        Fut: std::future::Future<Output = R>,
    {
        let loan = self.loan(timeout).await?;
        Ok(f(&loan).await)
    }

    /// Async loan with timeout (mutable)
    #[cfg(feature = "rt-tokio")]
    pub async fn with_loan_mut_async<R, Fut, F>(
        &self,
        timeout: std::time::Duration,
        f: F,
    ) -> std::io::Result<R>
    where
        F: for<'a> FnOnce(&'a mut FDB) -> Fut,
        Fut: std::future::Future<Output = R>,
    {
        let mut loan = self.loan(timeout).await?;
        Ok(f(&mut loan).await)
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/database/fdb/pool_tests.rs"]
mod tests;
