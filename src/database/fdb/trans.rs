use crate::database::fdb::{db::FDB, future::FDBFuture};
use std::ffi::CStr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FDBStreamingMode {
    WantAll = -2,
    Iterator = -1,
    Exact = 0,
    Small = 1,
    Medium = 2,
    Large = 3,
    Serial = 4,
}

impl From<FDBStreamingMode> for i32 {
    fn from(mode: FDBStreamingMode) -> i32 {
        match mode {
            FDBStreamingMode::WantAll => {
                foundationdb_sys::FDBStreamingMode_FDB_STREAMING_MODE_WANT_ALL
            }
            FDBStreamingMode::Iterator => {
                foundationdb_sys::FDBStreamingMode_FDB_STREAMING_MODE_ITERATOR
            }
            FDBStreamingMode::Exact => foundationdb_sys::FDBStreamingMode_FDB_STREAMING_MODE_EXACT,
            FDBStreamingMode::Small => foundationdb_sys::FDBStreamingMode_FDB_STREAMING_MODE_SMALL,
            FDBStreamingMode::Medium => {
                foundationdb_sys::FDBStreamingMode_FDB_STREAMING_MODE_MEDIUM
            }
            FDBStreamingMode::Large => foundationdb_sys::FDBStreamingMode_FDB_STREAMING_MODE_LARGE,
            FDBStreamingMode::Serial => {
                foundationdb_sys::FDBStreamingMode_FDB_STREAMING_MODE_SERIAL
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FDBTransactionOption {
    CausalWriteRisky = 10,
    CausalReadRisky = 20,
    CausalReadDisable = 21,
    IncludePortInAddress = 23,
    NextWriteNoWriteConflictRange = 30,
    CommitOnFirstProxy = 40,
    CheckWritesEnable = 50,
    ReadYourWritesDisable = 51,
    ReadAheadDisable = 52,
    ReadServerSideCacheEnable = 507,
    ReadServerSideCacheDisable = 508,
    ReadPriorityNormal = 509,
    ReadPriorityLow = 510,
    ReadPriorityHigh = 511,
    DurabilityDatacenter = 110,
    DurabilityRisky = 120,
    DurabilityDevNullIsWebScale = 130,
    PrioritySystemImmediate = 200,
    PriorityBatch = 201,
    InitializeNewDatabase = 300,
    AccessSystemKeys = 301,
    ReadSystemKeys = 302,
    RawAccess = 303,
    BypassStorageQuota = 304,
    DebugDump = 400,
    DebugRetryLogging = 401,
    TransactionLoggingEnable = 402,
    DebugTransactionIdentifier = 403,
    LogTransaction = 404,
    TransactionLoggingMaxFieldLength = 405,
    ServerRequestTracing = 406,
    Timeout = 500,
    RetryLimit = 501,
    MaxRetryDelay = 502,
    SizeLimit = 503,
    IdempotencyId = 504,
    AutomaticIdempotency = 505,
    SnapshotRYWEnable = 600,
    SnapshotRYWDisable = 601,
    LockAware = 700,
    UsedDuringCommitProtectionDisable = 701,
    ReadLockAware = 702,
    FirstInBatch = 710,
    UseProvisionalProxies = 711,
    ReportConflictingKeys = 712,
    SpecialKeySpaceRelaxed = 713,
    SpecialKeySpaceEnableWrites = 714,
    Tag = 800,
    AutoThrottleTag = 801,
    SpanParent = 900,
    ExpensiveClearCostEstimationEnable = 1000,
    BypassUnreadable = 1100,
    UseGrvCache = 1101,
    SkipGrvCache = 1102,
    AuthorizationToken = 2000,
}

/// A range read. `snapshot` defaults to `false` in every constructor: the read
/// adds a read conflict range, so a transaction committed through `run` (or a
/// manual retry loop) aborts and replays when another transaction changed the
/// range after it was read. Set `snapshot: true` only for reads that may
/// observe stale data without breaking correctness, such as read-only scans
/// or scans protected by explicit conflict ranges.
pub struct FDBRange<'a> {
    pub begin_key: &'a [u8],
    pub begin_or_equal: bool,
    pub begin_offset: i32,
    pub end_key: &'a [u8],
    pub end_or_equal: bool,
    pub end_offset: i32,
    pub limit: i32,
    pub target_bytes: i32,
    pub mode: FDBStreamingMode,
    pub iteration: i32,
    pub snapshot: bool,
    pub reverse: bool,
}

pub type FDBKeyValue = (Vec<u8>, Vec<u8>);
pub type FDBRangeResult = (Vec<FDBKeyValue>, bool);

#[inline]
pub fn prefix_end(prefix: &[u8]) -> Option<Vec<u8>> {
    let mut end = prefix.to_vec();
    while let Some(last) = end.last_mut() {
        if *last != 0xFF {
            *last += 1;
            return Some(end);
        }
        end.pop();
    }
    None
}

impl<'a> FDBRange<'a> {
    pub fn between(begin: &'a [u8], end: &'a [u8], limit: i32) -> Self {
        Self {
            begin_key: begin,
            begin_or_equal: false,
            begin_offset: 1,
            end_key: end,
            end_or_equal: false,
            end_offset: 1,
            limit,
            target_bytes: 1 << 20,
            mode: FDBStreamingMode::WantAll,
            iteration: 0,
            snapshot: false,
            reverse: false,
        }
    }

    pub fn exact_prefix(prefix: &'a [u8], end: &'a [u8], limit: i32) -> Self {
        Self::between(prefix, end, limit)
    }

    /// Opt in to (or out of) a snapshot read, which adds no read conflict.
    pub fn snapshot(mut self, snapshot: bool) -> Self {
        self.snapshot = snapshot;
        self
    }
}

/// An owned [`FDBRange`]. Like it, `snapshot` defaults to `false`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FDBOwnedRange {
    pub begin_key: Vec<u8>,
    pub begin_or_equal: bool,
    pub begin_offset: i32,
    pub end_key: Vec<u8>,
    pub end_or_equal: bool,
    pub end_offset: i32,
    pub limit: i32,
    pub target_bytes: i32,
    pub mode: FDBStreamingMode,
    pub iteration: i32,
    pub snapshot: bool,
    pub reverse: bool,
}

impl FDBOwnedRange {
    pub fn between(begin: impl Into<Vec<u8>>, end: impl Into<Vec<u8>>, limit: i32) -> Self {
        Self {
            begin_key: begin.into(),
            begin_or_equal: false,
            begin_offset: 1,
            end_key: end.into(),
            end_or_equal: false,
            end_offset: 1,
            limit,
            target_bytes: 1 << 20,
            mode: FDBStreamingMode::WantAll,
            iteration: 0,
            snapshot: false,
            reverse: false,
        }
    }

    pub fn prefix(prefix: &[u8], limit: i32) -> Option<Self> {
        Some(Self::between(prefix.to_vec(), prefix_end(prefix)?, limit))
    }

    pub fn as_range(&self) -> FDBRange<'_> {
        FDBRange {
            begin_key: &self.begin_key,
            begin_or_equal: self.begin_or_equal,
            begin_offset: self.begin_offset,
            end_key: &self.end_key,
            end_or_equal: self.end_or_equal,
            end_offset: self.end_offset,
            limit: self.limit,
            target_bytes: self.target_bytes,
            mode: self.mode,
            iteration: self.iteration,
            snapshot: self.snapshot,
            reverse: self.reverse,
        }
    }

    pub fn after_key(mut self, key: &[u8]) -> Self {
        self.begin_key.clear();
        self.begin_key.extend_from_slice(key);
        self.begin_or_equal = true;
        self.begin_offset = 1;
        self.iteration = self.iteration.saturating_add(1);
        self
    }

    pub fn with_limit(mut self, limit: i32) -> Self {
        self.limit = limit;
        self
    }

    pub fn with_target_bytes(mut self, target_bytes: i32) -> Self {
        self.target_bytes = target_bytes;
        self
    }

    pub fn with_streaming_mode(mut self, mode: FDBStreamingMode) -> Self {
        self.mode = mode;
        self
    }

    pub fn snapshot(mut self, snapshot: bool) -> Self {
        self.snapshot = snapshot;
        self
    }
}

pub enum FDBTransactionOutcome<R> {
    Ok(R),
    Retry(i32), // FDB error code
}

/// An exclusively owned transaction; raw handles cannot be used to clone it.
/// ```compile_fail
/// use sib::database::fdb::trans::FDBTransaction;
/// let transaction = FDBTransaction { trs: std::ptr::null_mut() };
/// ```
pub struct FDBTransaction {
    trs: *mut foundationdb_sys::FDBTransaction,
}

// SAFETY: FoundationDB transactions are client API handles that may be moved
// between threads. This wrapper owns one transaction pointer and destroys it
// exactly once in Drop.
unsafe impl Send for FDBTransaction {}
// SAFETY: The C API serializes access to transaction handles. Methods on this
// wrapper take `&self`, matching the C handle model; callers are still
// responsible for FoundationDB's transaction semantics.
unsafe impl Sync for FDBTransaction {}

/// A FoundationDB error, preserved inside `std::io::Error` for transaction retries.
#[derive(Debug)]
pub struct FDBError {
    pub code: i32,
    message: String,
}

impl std::fmt::Display for FDBError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "FDB error {}: {}", self.code, self.message)
    }
}

impl std::error::Error for FDBError {}

/// The FDB error code carried by `error`, if it came from FoundationDB.
pub fn fdb_error_code(error: &std::io::Error) -> Option<i32> {
    error
        .get_ref()
        .and_then(|e| e.downcast_ref::<FDBError>())
        .map(|e| e.code)
}

/// The FDB error code of a waited-on future. A future that is still not ready
/// after its wait (the network was stopped, or the async callback could not be
/// registered) is an error rather than a success code.
pub(crate) fn ready_code(fut: &FDBFuture) -> std::io::Result<i32> {
    if !fut.is_ready() {
        if crate::database::fdb::network::is_network_stopped() {
            return Err(crate::database::fdb::network::network_stopped_error());
        }
        return Err(std::io::Error::other(
            "FDB future is not ready after waiting",
        ));
    }
    Ok(fut.get_error_code())
}

/// `Ok` when a waited-on future completed without an FDB error.
pub(crate) fn ready_result(fut: &FDBFuture) -> std::io::Result<()> {
    match ready_code(fut)? {
        0 => Ok(()),
        code => Err(fdb_err(code)),
    }
}

/// The length of a buffer passed to the C API, which takes `int` lengths.
/// FDB itself rejects keys over 10,000 bytes and values over 100,000 bytes
/// (`key_too_large` / `value_too_large`); this only guards the conversion.
#[inline]
fn c_len(bytes: &[u8], what: &str) -> std::io::Result<i32> {
    i32::try_from(bytes.len()).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "FDB {what} of {} bytes is longer than i32::MAX",
                bytes.len()
            ),
        )
    })
}

/// The value of a ready `get` future; `None` when the key is absent.
fn optional_value(fut: &FDBFuture) -> std::io::Result<Option<Vec<u8>>> {
    ready_result(fut)?;
    match fut.get_value() {
        Ok(v) => Ok(Some(v.to_vec())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

#[inline]
pub(crate) fn fdb_err(code: i32) -> std::io::Error {
    std::io::Error::other(FDBError {
        code,
        message: fdb_error_message(code),
    })
}

/// Like [`fdb_err`], with `context` in front of FDB's message. The code stays
/// available through [`fdb_error_code`].
pub(crate) fn fdb_err_context(code: i32, context: &str) -> std::io::Error {
    std::io::Error::other(FDBError {
        code,
        message: format!("{context}: {}", fdb_error_message(code)),
    })
}

fn fdb_error_message(code: i32) -> String {
    let cstr = unsafe { foundationdb_sys::fdb_get_error(code) };
    if cstr.is_null() {
        return String::from("unknown error");
    }
    unsafe { CStr::from_ptr(cstr) }
        .to_string_lossy()
        .into_owned()
}

impl FDBTransaction {
    #[inline]
    pub fn new(db: &FDB) -> std::io::Result<Self> {
        crate::database::fdb::network::ensure_network_running()?;
        let mut trs: *mut foundationdb_sys::FDBTransaction = std::ptr::null_mut();
        let rc = unsafe { foundationdb_sys::fdb_database_create_transaction(db.db, &mut trs) };
        if rc != 0 {
            return Err(fdb_err(rc));
        }
        Ok(Self { trs })
    }

    /// Adopt a future the C API just returned, failing fast once the network
    /// has been stopped (the future could never complete).
    #[inline]
    fn adopt(raw: *mut foundationdb_sys::FDBFuture) -> std::io::Result<FDBFuture> {
        // SAFETY: `raw` was just returned by an FDB call that transfers
        // ownership of a new future to the caller.
        let fut = unsafe { FDBFuture::new(raw) }?;
        crate::database::fdb::network::ensure_network_running()?;
        Ok(fut)
    }

    /// Stage a clear of `key`. Errors only if `key` is too long for the C API.
    #[inline]
    pub fn clear(&self, key: &[u8]) -> std::io::Result<&Self> {
        let key_len = c_len(key, "key")?;
        unsafe { foundationdb_sys::fdb_transaction_clear(self.trs, key.as_ptr(), key_len) };
        Ok(self)
    }

    /// Stage a write. Errors only if `key` or `value` is too long for the C API.
    #[inline]
    pub fn set(&self, key: &[u8], value: &[u8]) -> std::io::Result<&Self> {
        let key_len = c_len(key, "key")?;
        let value_len = c_len(value, "value")?;
        unsafe {
            foundationdb_sys::fdb_transaction_set(
                self.trs,
                key.as_ptr(),
                key_len,
                value.as_ptr(),
                value_len,
            )
        };
        Ok(self)
    }

    /// Stage a clear of `[start, end)`. Errors only if a key is too long for
    /// the C API.
    #[inline]
    pub fn clear_range(&self, start: &[u8], end: &[u8]) -> std::io::Result<&Self> {
        let start_len = c_len(start, "range begin key")?;
        let end_len = c_len(end, "range end key")?;
        unsafe {
            foundationdb_sys::fdb_transaction_clear_range(
                self.trs,
                start.as_ptr(),
                start_len,
                end.as_ptr(),
                end_len,
            )
        };
        Ok(self)
    }

    /// Set a transaction option. Returns FDB's error if it rejects the option
    /// or its value.
    #[inline]
    pub fn set_option(&self, option: FDBTransactionOption, value: &[u8]) -> std::io::Result<()> {
        let (ptr, len) = if value.is_empty() {
            (std::ptr::null(), 0)
        } else {
            (value.as_ptr(), c_len(value, "option value")?)
        };
        let rc = unsafe {
            foundationdb_sys::fdb_transaction_set_option(self.trs, option as u32, ptr, len)
        };
        if rc != 0 {
            return Err(fdb_err(rc));
        }
        Ok(())
    }

    #[inline]
    pub fn get(&self, key: &[u8], snapshot: bool) -> std::io::Result<FDBFuture> {
        let key_len = c_len(key, "key")?;
        Self::adopt(unsafe {
            foundationdb_sys::fdb_transaction_get(self.trs, key.as_ptr(), key_len, snapshot as i32)
        })
    }

    /// Read once. Errors must retry the entire transaction, for example with `run`.
    #[inline]
    pub fn get_blocking_value_optional(
        &self,
        key: &[u8],
        snapshot: bool,
    ) -> std::io::Result<Option<Vec<u8>>> {
        let fut = self.get(key, snapshot)?;
        fut.wait();
        optional_value(&fut)
    }

    /// Read several keys with every read in flight at once, so the batch costs
    /// about one round trip instead of one per key. Values come back in key
    /// order. Errors must retry the entire transaction.
    pub fn get_many_blocking<K: AsRef<[u8]>>(
        &self,
        keys: &[K],
        snapshot: bool,
    ) -> std::io::Result<Vec<Option<Vec<u8>>>> {
        let futs = keys
            .iter()
            .map(|key| self.get(key.as_ref(), snapshot))
            .collect::<std::io::Result<Vec<_>>>()?;
        futs.iter()
            .map(|fut| {
                fut.wait();
                optional_value(fut)
            })
            .collect()
    }

    /// Add a read conflict on `key` alone, as a non-snapshot read of it would.
    /// The commit then fails with `not_committed` if another transaction
    /// changed `key` after this transaction's read version.
    pub fn add_read_conflict_key(&self, key: &[u8]) -> std::io::Result<()> {
        let mut end = Vec::with_capacity(key.len() + 1);
        end.extend_from_slice(key);
        end.push(0);
        self.add_read_conflict_range(key, &end)
    }

    /// Add a read conflict on `[begin, end)`.
    pub fn add_read_conflict_range(&self, begin: &[u8], end: &[u8]) -> std::io::Result<()> {
        let begin_len = c_len(begin, "conflict range begin key")?;
        let end_len = c_len(end, "conflict range end key")?;
        let rc = unsafe {
            foundationdb_sys::fdb_transaction_add_conflict_range(
                self.trs,
                begin.as_ptr(),
                begin_len,
                end.as_ptr(),
                end_len,
                foundationdb_sys::FDBConflictRangeType_FDB_CONFLICT_RANGE_TYPE_READ,
            )
        };
        if rc != 0 {
            return Err(fdb_err(rc));
        }
        Ok(())
    }

    /// Prepare the next attempt after `error`. An FDB error goes through
    /// `on_error`, which resets the transaction and backs off when the error is
    /// retryable and the retry limit and timeout allow it; the caller then
    /// replays the whole transaction. Any other error is returned as is.
    pub fn retry_or_fail_blocking(&self, error: std::io::Error) -> std::io::Result<()> {
        match fdb_error_code(&error) {
            Some(code) => self.on_error_blocking(code),
            None => Err(error),
        }
    }

    /// Returns a future for range read. (Used only inside retry loop below.)
    #[inline]
    pub fn get_range<'a>(&self, range: &FDBRange<'a>) -> std::io::Result<FDBFuture> {
        let begin_len = c_len(range.begin_key, "range begin key")?;
        let end_len = c_len(range.end_key, "range end key")?;
        Self::adopt(unsafe {
            foundationdb_sys::fdb_transaction_get_range(
                self.trs,
                range.begin_key.as_ptr(),
                begin_len,
                range.begin_or_equal as i32,
                range.begin_offset,
                range.end_key.as_ptr(),
                end_len,
                range.end_or_equal as i32,
                range.end_offset,
                range.limit,
                range.target_bytes,
                i32::from(range.mode),
                range.iteration,
                range.snapshot as i32,
                range.reverse as i32,
            )
        })
    }

    fn parse_range_result(fut: &FDBFuture) -> std::io::Result<FDBRangeResult> {
        ready_result(fut)?;

        let mut kvs_ptr: *const foundationdb_sys::FDBKeyValue = std::ptr::null();
        let mut count: i32 = 0;
        let mut more: i32 = 0;
        let rc = unsafe {
            foundationdb_sys::fdb_future_get_keyvalue_array(
                fut.as_ptr(),
                &mut kvs_ptr,
                &mut count,
                &mut more,
            )
        };
        if rc != 0 {
            return Err(fdb_err(rc));
        }

        if count <= 0 || kvs_ptr.is_null() {
            return Ok((Vec::new(), more != 0));
        }

        #[inline]
        unsafe fn copy_bytes(ptr: *const u8, len: usize) -> Vec<u8> {
            if ptr.is_null() || len == 0 {
                return Vec::new();
            }
            // NOTE: value/key buffers are byte-aligned; &[u8] is fine.
            unsafe { std::slice::from_raw_parts(ptr, len).to_vec() }
        }

        let mut out = Vec::with_capacity(count as usize);

        for i in 0..(count as usize) {
            // Read struct without assuming alignment
            let kv = unsafe { kvs_ptr.add(i).read_unaligned() };

            let klen = kv.key_length as usize;
            let vlen = kv.value_length as usize;

            let key = unsafe { copy_bytes(kv.key, klen) };
            let val = unsafe { copy_bytes(kv.value, vlen) };

            out.push((key, val));
        }

        Ok((out, more != 0))
    }

    #[inline]
    pub fn get_range_blocking<'a>(&self, range: &FDBRange<'a>) -> std::io::Result<FDBRangeResult> {
        let fut = self.get_range(range)?;
        fut.wait();
        Self::parse_range_result(&fut)
    }

    #[inline]
    pub fn get_owned_range_blocking(
        &self,
        range: &FDBOwnedRange,
    ) -> std::io::Result<FDBRangeResult> {
        self.get_range_blocking(&range.as_range())
    }

    pub fn scan_prefix_blocking<F>(
        &self,
        prefix: &[u8],
        batch_size: i32,
        mut visit: F,
    ) -> std::io::Result<()>
    where
        F: FnMut(&[FDBKeyValue]) -> std::io::Result<()>,
    {
        if batch_size <= 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "batch_size must be positive",
            ));
        }

        let mut range = FDBOwnedRange::prefix(prefix, batch_size).ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "prefix range has no finite end",
            )
        })?;

        loop {
            let (batch, more) = self.get_owned_range_blocking(&range)?;
            if batch.is_empty() {
                return Ok(());
            }

            visit(&batch)?;

            // Keying off the short batch would silently drop the rest of the prefix.
            if !more {
                return Ok(());
            }

            let Some((last_key, _)) = batch.last() else {
                return Ok(());
            };
            range = range.after_key(last_key);
        }
    }

    #[inline]
    pub fn commit(&self) -> std::io::Result<FDBFuture> {
        Self::adopt(unsafe { foundationdb_sys::fdb_transaction_commit(self.trs) })
    }

    /// Simple blocking commit (no replay). Keep for niche cases.
    #[inline]
    pub fn commit_blocking(&self) -> std::io::Result<()> {
        let fut = self.commit()?;
        fut.wait();
        ready_result(&fut)
    }

    #[inline]
    pub fn watch(&self, key: &[u8]) -> std::io::Result<FDBFuture> {
        let key_len = c_len(key, "key")?;
        Self::adopt(unsafe {
            foundationdb_sys::fdb_transaction_watch(self.trs, key.as_ptr(), key_len)
        })
    }

    #[inline]
    fn on_error_future(&self, code: i32) -> std::io::Result<FDBFuture> {
        Self::adopt(unsafe { foundationdb_sys::fdb_transaction_on_error(self.trs, code) })
    }

    #[inline]
    fn on_error_blocking(&self, code: i32) -> std::io::Result<()> {
        let fut = self.on_error_future(code)?;
        fut.wait();
        ready_result(&fut)
    }
}

#[cfg(any(feature = "rt-tokio", feature = "rt-glommio"))]
impl FDBTransaction {
    /// Read once without resetting earlier reads or writes on failure.
    /// The caller must replay the entire transaction after a retryable error.
    pub async fn get_async_value_optional(
        &self,
        key: &[u8],
        snapshot: bool,
    ) -> std::io::Result<Option<Vec<u8>>> {
        let fut = self.get(key, snapshot)?;
        fut.ready().await;
        optional_value(&fut)
    }

    /// Read several keys with every read in flight at once, so the batch costs
    /// about one round trip instead of one per key. Values come back in key
    /// order. Errors must retry the entire transaction.
    pub async fn get_many_async<K: AsRef<[u8]>>(
        &self,
        keys: &[K],
        snapshot: bool,
    ) -> std::io::Result<Vec<Option<Vec<u8>>>> {
        let futs = keys
            .iter()
            .map(|key| self.get(key.as_ref(), snapshot))
            .collect::<std::io::Result<Vec<_>>>()?;
        let mut values = Vec::with_capacity(futs.len());
        for fut in &futs {
            fut.ready().await;
            values.push(optional_value(fut)?);
        }
        Ok(values)
    }

    /// Async range read (single batch).
    pub async fn get_range_async<'a>(
        &self,
        range: &FDBRange<'a>,
    ) -> std::io::Result<FDBRangeResult> {
        let fut = self.get_range(range)?;
        fut.ready().await;
        Self::parse_range_result(&fut)
    }

    #[inline]
    pub async fn get_owned_range_async(
        &self,
        range: &FDBOwnedRange,
    ) -> std::io::Result<FDBRangeResult> {
        self.get_range_async(&range.as_range()).await
    }

    /// Async commit (no replay; the caller drives retries).
    pub async fn commit_async(&self) -> std::io::Result<()> {
        let fut = self.commit()?;
        fut.ready().await;
        ready_result(&fut)
    }

    async fn on_error_async(&self, code: i32) -> std::io::Result<()> {
        let fut = self.on_error_future(code)?;
        fut.ready().await;
        ready_result(&fut)
    }

    /// Prepare the next attempt after `error`. An FDB error goes through
    /// `on_error`, which resets the transaction and backs off when the error is
    /// retryable and the retry limit and timeout allow it; the caller then
    /// replays the whole transaction. Any other error is returned as is.
    pub async fn retry_or_fail_async(&self, error: std::io::Error) -> std::io::Result<()> {
        match fdb_error_code(&error) {
            Some(code) => self.on_error_async(code).await,
            None => Err(error),
        }
    }
}

impl Drop for FDBTransaction {
    fn drop(&mut self) {
        if !self.trs.is_null() {
            unsafe { foundationdb_sys::fdb_transaction_destroy(self.trs) }
        }
    }
}

/// Run `f` in a transaction and commit it, replaying both after a retryable
/// error. The database's retry limit and timeout (see `FDBOptions`) bound the
/// retries; a `may` coroutine parks instead of blocking its worker thread.
#[inline]
pub fn run<R, F>(db: &FDB, mut f: F) -> std::io::Result<R>
where
    F: FnMut(&FDBTransaction) -> std::io::Result<FDBTransactionOutcome<R>>,
{
    // Create the transaction ONCE and reuse it across retries
    let trx = FDBTransaction::new(db)?;
    loop {
        // user logic
        let outcome = match f(&trx) {
            Ok(outcome) => outcome,
            Err(error) => {
                trx.retry_or_fail_blocking(error)?;
                continue;
            }
        };
        let out = match outcome {
            FDBTransactionOutcome::Ok(v) => v,
            FDBTransactionOutcome::Retry(code) => {
                trx.on_error_blocking(code)?;
                continue;
            }
        };

        // commit
        let fut = trx.commit()?;
        fut.wait();
        let code = ready_code(&fut)?;

        if code == 0 {
            return Ok(out);
        }

        trx.on_error_blocking(code)?;
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/database/fdb/trans_tests.rs"]
mod tests;
