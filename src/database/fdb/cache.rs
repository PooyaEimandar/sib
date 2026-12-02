//! A TTL cache stored in FoundationDB, with expired rows collected by bucket.
//!
//! Layout, where `{ns}` is preceded by its length so that no (namespace, key)
//! pair can spell another namespace's key:
//!   /cache/{ns_len_be(4)}{ns}/data/{key}                -> [expiry_be(8) | value...]
//!   /cache/{ns_len_be(4)}{ns}/ttl/{bucket_be(8)}{key_len_be(4)}{key} -> ""
//!   /cache/{ns_len_be(4)}{ns}/gc/last_bucket            -> bucket_be(8)
//!
//! On-disk format change: earlier versions wrote `/cache/{ns}/...` without the
//! length prefix. Rows written in that layout are neither read nor collected
//! by this version; after upgrading, call
//! [`BucketTtlCache::clear_legacy_layout`] once per namespace to delete them.
//!
//! Correctness under clock skew: a row's TTL bucket comes from the writer's
//! clock, and GC never looks below its checkpoint again. So `set` reads the
//! checkpoint in its own transaction and never writes a TTL row at or below
//! it; GC moves the checkpoint in the same transaction that reads (without
//! snapshot) every TTL row between the old checkpoint and the end of the
//! bucket it finishes. Each side reads what the other writes, so FDB aborts
//! one of two overlapping transactions and a TTL row can never land in, or be
//! cleared from, a bucket GC has already finished.

#[cfg(any(feature = "rt-may", feature = "rt-tokio", feature = "rt-glommio", test))]
use crate::database::fdb::trans::FDBRange;
#[cfg(any(feature = "rt-may", feature = "rt-tokio", feature = "rt-glommio"))]
use crate::database::fdb::{db::FDB, pool::Loan};
use crate::database::fdb::{
    pool::FDBPool,
    trans::{FDBKeyValue, FDBTransaction},
};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[inline]
fn now_ms() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis(),
    )
    .unwrap_or(u64::MAX)
}

const ROOT_PFX: &[u8] = b"/cache/";
const DATA_SEG: &[u8] = b"/data/";
const TTL_SEG: &[u8] = b"/ttl/";
const GC_LAST: &[u8] = b"/gc/last_bucket";

/// The pause between two buckets while GC catches up on a backlog. Finishing a
/// bucket moves the checkpoint, which every concurrent `set` reads: back to
/// back moves would keep aborting them.
#[cfg(any(feature = "rt-may", feature = "rt-tokio", feature = "rt-glommio"))]
const GC_CATCH_UP_PAUSE: Duration = Duration::from_millis(5);

/// The start of the bucket holding `ts_ms`. `bucket_ms` is a public field, so
/// a zero is reported here instead of dividing by it.
#[inline]
fn bucket_of(ts_ms: u64, bucket_ms: u64) -> std::io::Result<u64> {
    ts_ms
        .checked_div(bucket_ms)
        .map(|n| n * bucket_ms)
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "BucketTtlCache::bucket_ms must be greater than zero",
            )
        })
}

#[inline]
fn prefix_end(prefix: &[u8]) -> Option<Vec<u8>> {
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

/// The length of `/cache/{ns_len}{ns}`.
#[inline]
fn ns_header_len(ns: &[u8]) -> usize {
    ROOT_PFX.len() + 4 + ns.len()
}

/// `/cache/{ns_len}{ns}{seg}`, with room for `extra` more bytes.
#[inline]
fn ns_key(ns: &[u8], seg: &[u8], extra: usize) -> Vec<u8> {
    let mut k = Vec::with_capacity(ns_header_len(ns) + seg.len() + extra);
    k.extend_from_slice(ROOT_PFX);
    // FDB keys are at most 10 kB, so a real namespace length always fits.
    k.extend_from_slice(&u32::try_from(ns.len()).unwrap_or(u32::MAX).to_be_bytes());
    k.extend_from_slice(ns);
    k.extend_from_slice(seg);
    k
}

#[inline]
fn k_data_for(ns: &[u8], key: &[u8]) -> Vec<u8> {
    let mut k = ns_key(ns, DATA_SEG, key.len());
    k.extend_from_slice(key);
    k
}

#[inline]
fn ttl_bucket_prefix(ns: &[u8], bucket: u64) -> Vec<u8> {
    let mut k = ns_key(ns, TTL_SEG, 8);
    k.extend_from_slice(&bucket.to_be_bytes());
    k
}

#[inline]
fn k_ttl_for(ns: &[u8], bucket: u64, key: &[u8]) -> Vec<u8> {
    let mut k = ttl_bucket_prefix(ns, bucket);
    k.extend_from_slice(&u32::try_from(key.len()).unwrap_or(u32::MAX).to_be_bytes());
    k.extend_from_slice(key);
    k
}

#[inline]
fn pfx_bucket_for(ns: &[u8], bucket: u64) -> Option<(Vec<u8>, Vec<u8>)> {
    let start = ttl_bucket_prefix(ns, bucket);
    let end = prefix_end(&start)?;
    Some((start, end))
}

#[inline]
fn k_gc_checkpoint_for(ns: &[u8]) -> Vec<u8> {
    ns_key(ns, GC_LAST, 0)
}

#[inline]
fn data_key_from_ttl_key(ns: &[u8], bucket: u64, ttl_key: &[u8]) -> Option<Vec<u8>> {
    let prefix = ttl_bucket_prefix(ns, bucket);
    let rest = ttl_key.strip_prefix(prefix.as_slice())?;
    let len_bytes: [u8; 4] = rest.get(..4)?.try_into().ok()?;
    let key_len = u32::from_be_bytes(len_bytes) as usize;
    let key = rest.get(4..4 + key_len)?;
    if rest.len() != 4 + key_len {
        return None;
    }
    Some(k_data_for(ns, key))
}

/// `/cache/{ns}{seg}`: a key prefix of the layout before the length prefix.
#[cfg(any(feature = "rt-may", feature = "rt-tokio", feature = "rt-glommio", test))]
#[inline]
fn legacy_key(ns: &[u8], seg: &[u8]) -> Vec<u8> {
    let mut k = Vec::with_capacity(ROOT_PFX.len() + ns.len() + seg.len());
    k.extend_from_slice(ROOT_PFX);
    k.extend_from_slice(ns);
    k.extend_from_slice(seg);
    k
}

/// Stage deleting the rows `ns` wrote in the layout before the length prefix:
/// every key under `/cache/{ns}/data/` and `/cache/{ns}/ttl/`, and the key
/// `/cache/{ns}/gc/last_bucket`.
///
/// These ranges never reach a key of the current layout,
/// `/cache/{len_be(4)}{ns'}...`, of any namespace: such a key starts with
/// `/cache/` and then the big-endian length of `ns'`, whose first two bytes
/// are zero (an FDB key is at most 10 000 bytes, so the length is below
/// 65 536). An old range starts with `/cache/` and then `ns` followed by `/`,
/// whose first two bytes are both zero only if `ns` starts with two NUL bytes:
/// `/cache/\0\0\0\x05hello/data/` is also the data prefix of namespace
/// `hello`. Such a namespace is refused with `InvalidInput` (delete its old
/// rows by hand). The old layout could not tell a namespace from a longer one
/// that extends it with `/` (`a` and `a/data`), so old rows of the longer one
/// may go too; this version reads neither.
#[cfg(any(feature = "rt-may", feature = "rt-tokio", feature = "rt-glommio", test))]
fn stage_clear_legacy(trx: &FDBTransaction, ns: &[u8]) -> std::io::Result<()> {
    check_legacy_ns(ns)?;
    for seg in [DATA_SEG, TTL_SEG] {
        let start = legacy_key(ns, seg);
        // ROOT_PFX contains non-0xff bytes, so this prefix always has a successor.
        let end = prefix_end(&start).ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "legacy cache prefix has no end key",
            )
        })?;
        trx.clear_range(&start, &end)?;
    }
    trx.clear(&legacy_key(ns, GC_LAST))?;
    Ok(())
}

/// Refuse a namespace whose old-layout keys could overlap the current layout;
/// see `stage_clear_legacy`.
#[cfg(any(feature = "rt-may", feature = "rt-tokio", feature = "rt-glommio", test))]
fn check_legacy_ns(ns: &[u8]) -> std::io::Result<()> {
    if ns.starts_with(&[0, 0]) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "a namespace starting with two NUL bytes has old-layout keys that \
             can overlap the current layout; delete them by hand",
        ));
    }
    Ok(())
}

/// The first TTL row in bucket `from` or later.
fn next_ttl_range(
    ns: &[u8],
    from: u64,
) -> std::io::Result<crate::database::fdb::trans::FDBOwnedRange> {
    let prefix = ns_key(ns, TTL_SEG, 0);
    // ROOT_PFX contains non-0xff bytes, so this prefix always has a successor.
    let end = prefix_end(&prefix).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "TTL prefix has no end key",
        )
    })?;
    Ok(crate::database::fdb::trans::FDBOwnedRange::between(
        ttl_bucket_prefix(ns, from),
        end,
        1,
    ))
}

fn oldest_bucket(ns: &[u8], rows: &[FDBKeyValue]) -> std::io::Result<Option<u64>> {
    let Some((key, _)) = rows.first() else {
        return Ok(None);
    };
    let offset = ns_header_len(ns) + TTL_SEG.len();
    let bytes: [u8; 8] = key
        .get(offset..offset + 8)
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "malformed TTL bucket key")
        })?;
    Ok(Some(u64::from_be_bytes(bytes)))
}

/// Whether a data row is expired at `now`. A row too short to carry an expiry
/// is malformed and counts as expired, so GC reclaims it.
#[inline]
fn is_expired(raw: &[u8], now: u64) -> bool {
    raw.get(..8)
        .and_then(|b| <[u8; 8]>::try_from(b).ok())
        .is_none_or(|be| now >= u64::from_be_bytes(be))
}

/// The first bucket GC should look at, given the stored checkpoint. Without a
/// valid checkpoint, start from the oldest stored bucket.
fn gc_start_bucket(last: Option<Vec<u8>>, bucket_ms: u64) -> u64 {
    last.and_then(|b| <[u8; 8]>::try_from(b.as_slice()).ok())
        .map_or(0, |be| u64::from_be_bytes(be).saturating_add(bucket_ms))
}

/// The TTL bucket of a row expiring at `exp_ms`, given the GC checkpoint read
/// in the same transaction. A writer whose clock lags would otherwise pick a
/// bucket GC has already finished and will never scan again, leaking the row;
/// clamping to the first bucket after the checkpoint keeps it collectable (GC
/// still checks the stored expiry before deleting the data row).
fn ttl_bucket(exp_ms: u64, last: Option<Vec<u8>>, bucket_ms: u64) -> std::io::Result<u64> {
    Ok(bucket_of(exp_ms, bucket_ms)?.max(gc_start_bucket(last, bucket_ms)))
}

/// The data keys named by a batch of TTL rows of `bucket`; malformed rows name none.
fn gc_targets(ns: &[u8], bucket: u64, rows: &[FDBKeyValue]) -> Vec<Vec<u8>> {
    rows.iter()
        .filter_map(|(k_ttl, _)| data_key_from_ttl_key(ns, bucket, k_ttl))
        .collect()
}

/// Stage one GC batch: clear every TTL row, and each data row whose value (read
/// with a snapshot read into `values`) is expired.
fn stage_gc_batch(
    trx: &FDBTransaction,
    rows: &[FDBKeyValue],
    targets: &[Vec<u8>],
    values: &[Option<Vec<u8>>],
    now: u64,
) -> std::io::Result<()> {
    for (kd, value) in targets.iter().zip(values) {
        if value.as_deref().is_some_and(|raw| is_expired(raw, now)) {
            // A snapshot read adds no conflict. Conflict on each row we delete,
            // so a concurrent `set` of it aborts this commit (and the retry
            // re-reads it) instead of being deleted.
            trx.add_read_conflict_key(kd)?;
            trx.clear(kd)?;
        }
    }
    for (k_ttl, _) in rows {
        trx.clear(k_ttl)?;
    }
    Ok(())
}

/// What one GC transaction staged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GcStep {
    /// No expired bucket after the checkpoint; nothing to commit.
    Idle,
    /// Cleared one batch of the oldest expired bucket; rows remain in it.
    Partial,
    /// Cleared the rest of the oldest expired bucket and moved the checkpoint
    /// onto it.
    Finished,
}

/// The TTL keys one GC step works on: everything from the first bucket after
/// the checkpoint up to the end of `bucket`, the oldest stored bucket.
struct GcSpan {
    k_gc: Vec<u8>,
    /// The first TTL key after the checkpoint.
    from_key: Vec<u8>,
    bucket: u64,
    start: Vec<u8>,
    end: Vec<u8>,
}

impl GcSpan {
    /// The span to collect, given the checkpoint and the first TTL row after
    /// it (`first`), or `None` when that row's bucket is not older than `limit`.
    fn new(
        ns: &[u8],
        from: u64,
        first: &[FDBKeyValue],
        limit: u64,
    ) -> std::io::Result<Option<Self>> {
        let Some(bucket) = oldest_bucket(ns, first)?.filter(|&bucket| bucket < limit) else {
            return Ok(None);
        };
        let (start, end) = pfx_bucket_for(ns, bucket)
            .ok_or_else(|| std::io::Error::other("TTL bucket prefix has no end key"))?;
        Ok(Some(Self {
            k_gc: k_gc_checkpoint_for(ns),
            from_key: ttl_bucket_prefix(ns, from),
            bucket,
            start,
            end,
        }))
    }

    /// The next batch of the bucket. Exact mode without a byte limit returns
    /// `limit` rows unless the bucket has fewer, so a short batch means the
    /// bucket is exhausted (FDB's `more` flag may be set spuriously).
    #[cfg(any(feature = "rt-may", feature = "rt-tokio", feature = "rt-glommio", test))]
    fn batch_range(&self, limit: i32) -> FDBRange<'_> {
        FDBRange {
            mode: crate::database::fdb::trans::FDBStreamingMode::Exact,
            target_bytes: 0,
            ..FDBRange::exact_prefix(&self.start, &self.end, limit)
        }
    }

    /// Stage the end of a GC step once its rows are read. When the batch holds
    /// the rest of the bucket, also move the checkpoint onto it, with a read
    /// conflict on every TTL key from the old checkpoint to the end of the
    /// bucket: a `set` that wrote a TTL row into that span after this
    /// transaction's read version makes this commit fail, and the replay
    /// collects the row instead of leaving it behind the checkpoint.
    fn stage(
        &self,
        trx: &FDBTransaction,
        rows: &[FDBKeyValue],
        targets: &[Vec<u8>],
        values: &[Option<Vec<u8>>],
        limit: i32,
        now: u64,
    ) -> std::io::Result<GcStep> {
        stage_gc_batch(trx, rows, targets, values, now)?;
        if usize::try_from(limit).is_ok_and(|limit| rows.len() >= limit) {
            return Ok(GcStep::Partial);
        }
        trx.add_read_conflict_range(&self.from_key, &self.end)?;
        trx.set(&self.k_gc, &self.bucket.to_be_bytes())?;
        Ok(GcStep::Finished)
    }
}

/// The async runtime driving the current task.
#[cfg(any(feature = "rt-tokio", feature = "rt-glommio"))]
#[derive(Clone, Copy)]
enum AsyncRuntime {
    #[cfg(feature = "rt-tokio")]
    Tokio,
    #[cfg(all(feature = "rt-glommio", target_os = "linux"))]
    Glommio,
}

#[cfg(any(feature = "rt-tokio", feature = "rt-glommio"))]
impl AsyncRuntime {
    /// Features are additive, so `rt-tokio` and `rt-glommio` may both be on.
    /// Then a task driven by a tokio runtime uses tokio's timers, and any other
    /// task glommio's.
    #[cfg(all(feature = "rt-tokio", feature = "rt-glommio", target_os = "linux"))]
    fn current() -> Self {
        if tokio::runtime::Handle::try_current().is_ok() {
            Self::Tokio
        } else {
            Self::Glommio
        }
    }

    #[cfg(all(
        feature = "rt-tokio",
        not(all(feature = "rt-glommio", target_os = "linux"))
    ))]
    fn current() -> Self {
        Self::Tokio
    }

    #[cfg(all(not(feature = "rt-tokio"), feature = "rt-glommio", target_os = "linux"))]
    fn current() -> Self {
        Self::Glommio
    }

    async fn sleep(self, duration: Duration) {
        match self {
            #[cfg(feature = "rt-tokio")]
            Self::Tokio => tokio::time::sleep(duration).await,
            #[cfg(all(feature = "rt-glommio", target_os = "linux"))]
            Self::Glommio => {
                glommio::timer::sleep(duration).await;
            }
        }
    }
}

/// A TTL cache over an [`FDBPool`]; see the module docs for the layout.
///
/// With `rt-tokio` and `rt-glommio` both enabled (Linux), each async method
/// uses the timers of the runtime driving the calling task, but its future
/// can hold a glommio timer and is then not `Send`: run it on a glommio
/// executor, a tokio `LocalSet`, or `block_on`, not through `tokio::spawn`.
#[derive(Clone)]
pub struct BucketTtlCache {
    pool: FDBPool,
    ns: Vec<u8>,
    /// GC granularity (default 60s). Must be greater than zero: `set` and
    /// `gc_once` return `ErrorKind::InvalidInput` otherwise.
    pub bucket_ms: u64,
    /// Safety cushion to avoid edge deletes (default 2 buckets)
    pub lazy_expiration_ms: u64,
    /// Max TTL rows per GC transaction (default 500). Each batch reads its data
    /// rows in parallel and commits on its own, well inside FDB's 5 s limit.
    pub gc_batch: usize,
    /// How long an operation waits for a free pool handle (default 1s).
    pub loan_timeout: Duration,
}

impl BucketTtlCache {
    pub fn new(pool: FDBPool, ns: impl AsRef<[u8]>) -> Self {
        Self {
            pool,
            ns: ns.as_ref().to_vec(),
            bucket_ms: 60_000,
            lazy_expiration_ms: 120_000,
            gc_batch: 500,
            loan_timeout: Duration::from_secs(1),
        }
    }

    #[inline]
    fn k_data(&self, key: &[u8]) -> Vec<u8> {
        k_data_for(&self.ns, key)
    }

    /// The range-read limit of one GC batch.
    #[inline]
    fn gc_limit(&self) -> i32 {
        i32::try_from(self.gc_batch).unwrap_or(i32::MAX).max(1)
    }

    /// The value stored for `value` expiring `ttl` from now, and that expiry.
    fn payload(&self, value: &[u8], ttl: Duration) -> std::io::Result<(Vec<u8>, u64)> {
        // Reject a zero bucket size before taking a pool handle.
        bucket_of(0, self.bucket_ms)?;
        let ttl_ms = u64::try_from(ttl.as_millis()).unwrap_or(u64::MAX);
        let exp_ms = now_ms().saturating_add(ttl_ms);
        let mut payload = Vec::with_capacity(8 + value.len());
        payload.extend_from_slice(&exp_ms.to_be_bytes());
        payload.extend_from_slice(value);
        Ok((payload, exp_ms))
    }

    /// The newest bucket `gc_once` may collect at `now`.
    fn gc_limit_bucket(&self, now: u64) -> std::io::Result<u64> {
        bucket_of(now.saturating_sub(self.lazy_expiration_ms), self.bucket_ms)
    }

    /// Wait up to `loan_timeout` for a pool handle.
    #[cfg(feature = "rt-may")]
    fn loan_blocking(&self) -> std::io::Result<Loan<'_, FDB>> {
        self.pool.loan_blocking(self.loan_timeout)
    }

    /// Wait up to `loan_timeout` for a pool handle, with the timer of the
    /// runtime driving this task.
    #[cfg(any(feature = "rt-tokio", feature = "rt-glommio"))]
    async fn loan_async(&self) -> std::io::Result<Loan<'_, FDB>> {
        match AsyncRuntime::current() {
            #[cfg(feature = "rt-tokio")]
            AsyncRuntime::Tokio => self.pool.loan(self.loan_timeout).await,
            #[cfg(all(feature = "rt-glommio", target_os = "linux"))]
            AsyncRuntime::Glommio => self.pool.loan_glommio(self.loan_timeout).await,
        }
    }

    /// Stage a `set` without committing it. The checkpoint read is not a
    /// snapshot read, so a concurrent GC that moves the checkpoint aborts this
    /// commit and the retry picks a bucket past the new checkpoint.
    #[cfg(any(feature = "rt-may", test))]
    fn stage_set_blocking(
        &self,
        trx: &FDBTransaction,
        key: &[u8],
        payload: &[u8],
        exp_ms: u64,
    ) -> std::io::Result<()> {
        let last = trx.get_blocking_value_optional(&k_gc_checkpoint_for(&self.ns), false)?;
        let bucket = ttl_bucket(exp_ms, last, self.bucket_ms)?;
        trx.set(&self.k_data(key), payload)?;
        trx.set(&k_ttl_for(&self.ns, bucket, key), b"")?;
        Ok(())
    }

    /// Stage a `set` without committing it; see `stage_set_blocking`.
    #[cfg(any(feature = "rt-tokio", feature = "rt-glommio"))]
    async fn stage_set_async(
        &self,
        trx: &FDBTransaction,
        key: &[u8],
        payload: &[u8],
        exp_ms: u64,
    ) -> std::io::Result<()> {
        let last = trx
            .get_async_value_optional(&k_gc_checkpoint_for(&self.ns), false)
            .await?;
        let bucket = ttl_bucket(exp_ms, last, self.bucket_ms)?;
        trx.set(&self.k_data(key), payload)?;
        trx.set(&k_ttl_for(&self.ns, bucket, key), b"")?;
        Ok(())
    }

    #[cfg(any(feature = "rt-tokio", feature = "rt-glommio"))]
    pub async fn set(&self, key: &[u8], value: &[u8], ttl: Duration) -> std::io::Result<()> {
        let (payload, exp_ms) = self.payload(value, ttl)?;
        let loan = self.loan_async().await?;
        let trx = FDBTransaction::new(&loan)?;
        loop {
            let attempt = match self.stage_set_async(&trx, key, &payload, exp_ms).await {
                Ok(()) => trx.commit_async().await,
                Err(e) => Err(e),
            };
            match attempt {
                Ok(()) => return Ok(()),
                Err(e) => trx.retry_or_fail_async(e).await?,
            }
        }
    }

    #[cfg(feature = "rt-may")]
    pub fn set(&self, key: &[u8], value: &[u8], ttl: Duration) -> std::io::Result<()> {
        let (payload, exp_ms) = self.payload(value, ttl)?;
        let loan = self.loan_blocking()?;
        let trx = FDBTransaction::new(&loan)?;
        loop {
            let attempt = self
                .stage_set_blocking(&trx, key, &payload, exp_ms)
                .and_then(|()| trx.commit_blocking());
            match attempt {
                Ok(()) => return Ok(()),
                Err(e) => trx.retry_or_fail_blocking(e)?,
            }
        }
    }

    #[cfg(feature = "rt-may")]
    pub fn get(&self, key: &[u8]) -> std::io::Result<Option<Vec<u8>>> {
        let loan = self.loan_blocking()?;
        let kd = self.k_data(key);
        let trx = FDBTransaction::new(&loan)?;

        // Non-snapshot read: for a live key the txn is dropped read-only
        let val = loop {
            match trx.get_blocking_value_optional(&kd, false) {
                Ok(val) => break val,
                Err(e) => trx.retry_or_fail_blocking(e)?,
            }
        };
        if let Some(raw) = val {
            if raw.len() < 8 {
                return Ok(None);
            }
            let mut be = [0u8; 8];
            be.copy_from_slice(&raw[..8]);
            let exp = u64::from_be_bytes(be);
            if now_ms() >= exp {
                // best-effort scrub; ttl index will be removed by GC
                if trx.clear(&kd).is_ok() {
                    let _ = trx.commit_blocking();
                }
                return Ok(None);
            }
            return Ok(Some(raw[8..].to_vec()));
        }
        Ok(None)
    }

    #[cfg(any(feature = "rt-tokio", feature = "rt-glommio"))]
    pub async fn get(&self, key: &[u8]) -> std::io::Result<Option<Vec<u8>>> {
        let loan = self.loan_async().await?;
        let kd = self.k_data(key);
        let trx = FDBTransaction::new(&loan)?;

        let val = loop {
            match trx.get_async_value_optional(&kd, false).await {
                Ok(val) => break val,
                Err(e) => trx.retry_or_fail_async(e).await?,
            }
        };
        if let Some(raw) = val {
            if raw.len() < 8 {
                return Ok(None);
            }
            let mut be = [0u8; 8];
            be.copy_from_slice(&raw[..8]);
            let exp = u64::from_be_bytes(be);
            if now_ms() >= exp {
                // best-effort scrub; ttl index will be removed by GC
                if trx.clear(&kd).is_ok() {
                    let _ = trx.commit_async().await;
                }
                return Ok(None);
            }
            return Ok(Some(raw[8..].to_vec()));
        }
        Ok(None)
    }

    #[cfg(feature = "rt-may")]
    pub fn delete(&self, key: &[u8]) -> std::io::Result<()> {
        let loan = self.loan_blocking()?;
        let kd = self.k_data(key);
        let trx = FDBTransaction::new(&loan)?;
        loop {
            let attempt = trx.clear(&kd).and_then(|_| trx.commit_blocking());
            match attempt {
                Ok(()) => return Ok(()),
                Err(e) => trx.retry_or_fail_blocking(e)?,
            }
        }
    }

    #[cfg(any(feature = "rt-tokio", feature = "rt-glommio"))]
    pub async fn delete(&self, key: &[u8]) -> std::io::Result<()> {
        let loan = self.loan_async().await?;
        let kd = self.k_data(key);
        let trx = FDBTransaction::new(&loan)?;
        loop {
            let attempt = match trx.clear(&kd) {
                Ok(_) => trx.commit_async().await,
                Err(e) => Err(e),
            };
            match attempt {
                Ok(()) => return Ok(()),
                Err(e) => trx.retry_or_fail_async(e).await?,
            }
        }
    }

    /// Collect the oldest expired bucket, if any. Returns whether any expired
    /// rows were collected.
    ///
    /// Each batch of `gc_batch` TTL rows is its own short transaction, retried
    /// with `on_error`, so a failure keeps the progress of earlier batches and
    /// the pool handle goes back between batches. The last batch of a bucket
    /// also moves the GC checkpoint past it.
    #[cfg(feature = "rt-may")]
    pub fn gc_once(&self) -> std::io::Result<bool> {
        let now = now_ms();
        let limit = self.gc_limit_bucket(now)?;
        let mut progressed = false;
        loop {
            let loan = self.loan_blocking()?;
            let trx = FDBTransaction::new(&loan)?;
            let step = loop {
                let attempt = self.gc_step_blocking(&trx, limit, now).and_then(|step| {
                    if step == GcStep::Idle {
                        Ok(step)
                    } else {
                        trx.commit_blocking().map(|()| step)
                    }
                });
                match attempt {
                    Ok(step) => break step,
                    Err(e) => trx.retry_or_fail_blocking(e)?,
                }
            };
            match step {
                GcStep::Idle => return Ok(progressed),
                GcStep::Partial => progressed = true,
                GcStep::Finished => return Ok(true),
            }
        }
    }

    /// Stage the next GC batch: find the oldest stored bucket after the
    /// checkpoint and, if it is older than `limit`, clear up to `gc_batch` of
    /// its rows. The checkpoint and TTL reads are not snapshots, so this step
    /// conflicts with a concurrent GC or `set`; see [`GcSpan::stage`].
    #[cfg(any(feature = "rt-may", test))]
    fn gc_step_blocking(
        &self,
        trx: &FDBTransaction,
        limit: u64,
        now: u64,
    ) -> std::io::Result<GcStep> {
        let last = trx.get_blocking_value_optional(&k_gc_checkpoint_for(&self.ns), false)?;
        let from = gc_start_bucket(last, self.bucket_ms);
        // Jump to the next stored bucket instead of stepping through empty ones.
        let (first, _) = trx.get_owned_range_blocking(&next_ttl_range(&self.ns, from)?)?;
        let Some(span) = GcSpan::new(&self.ns, from, &first, limit)? else {
            return Ok(GcStep::Idle);
        };
        let batch = self.gc_limit();
        let (rows, _) = trx.get_range_blocking(&span.batch_range(batch))?;
        let targets = gc_targets(&self.ns, span.bucket, &rows);
        // Snapshot reads: `stage_gc_batch` adds a conflict on each row it deletes.
        let values = trx.get_many_blocking(&targets, true)?;
        span.stage(trx, &rows, &targets, &values, batch, now)
    }

    /// Collect the oldest expired bucket, if any. Returns whether any expired
    /// rows were collected.
    ///
    /// Each batch of `gc_batch` TTL rows is its own short transaction, retried
    /// with `on_error`, so a failure keeps the progress of earlier batches and
    /// the pool handle goes back between batches. The last batch of a bucket
    /// also moves the GC checkpoint past it.
    #[cfg(any(feature = "rt-tokio", feature = "rt-glommio"))]
    pub async fn gc_once(&self) -> std::io::Result<bool> {
        let now = now_ms();
        let limit = self.gc_limit_bucket(now)?;
        let mut progressed = false;
        loop {
            let loan = self.loan_async().await?;
            let trx = FDBTransaction::new(&loan)?;
            let step = loop {
                let attempt = match self.gc_step_async(&trx, limit, now).await {
                    Ok(GcStep::Idle) => Ok(GcStep::Idle),
                    Ok(step) => trx.commit_async().await.map(|()| step),
                    Err(e) => Err(e),
                };
                match attempt {
                    Ok(step) => break step,
                    Err(e) => trx.retry_or_fail_async(e).await?,
                }
            };
            match step {
                GcStep::Idle => return Ok(progressed),
                GcStep::Partial => progressed = true,
                GcStep::Finished => return Ok(true),
            }
        }
    }

    /// Stage the next GC batch; see `gc_step_blocking`.
    #[cfg(any(feature = "rt-tokio", feature = "rt-glommio"))]
    async fn gc_step_async(
        &self,
        trx: &FDBTransaction,
        limit: u64,
        now: u64,
    ) -> std::io::Result<GcStep> {
        let last = trx
            .get_async_value_optional(&k_gc_checkpoint_for(&self.ns), false)
            .await?;
        let from = gc_start_bucket(last, self.bucket_ms);
        // Jump to the next stored bucket instead of stepping through empty ones.
        let (first, _) = trx
            .get_owned_range_async(&next_ttl_range(&self.ns, from)?)
            .await?;
        let Some(span) = GcSpan::new(&self.ns, from, &first, limit)? else {
            return Ok(GcStep::Idle);
        };
        let batch = self.gc_limit();
        let (rows, _) = trx.get_range_async(&span.batch_range(batch)).await?;
        let targets = gc_targets(&self.ns, span.bucket, &rows);
        // Snapshot reads: `stage_gc_batch` adds a conflict on each row it deletes.
        let values = trx.get_many_async(&targets, true).await?;
        span.stage(trx, &rows, &targets, &values, batch, now)
    }

    /// Delete the rows this namespace wrote in the layout of earlier versions
    /// (`/cache/{ns}/...`, without the length prefix), which this version
    /// neither reads nor collects. Run it once after upgrading; it is cheap
    /// (two range clears and a key clear in one transaction) and safe to
    /// repeat. Returns `InvalidInput` for a namespace starting with two NUL
    /// bytes, whose old keys can overlap the current layout.
    #[cfg(feature = "rt-may")]
    pub fn clear_legacy_layout(&self) -> std::io::Result<()> {
        check_legacy_ns(&self.ns)?;
        let loan = self.loan_blocking()?;
        let trx = FDBTransaction::new(&loan)?;
        loop {
            let attempt = stage_clear_legacy(&trx, &self.ns).and_then(|()| trx.commit_blocking());
            match attempt {
                Ok(()) => return Ok(()),
                Err(e) => trx.retry_or_fail_blocking(e)?,
            }
        }
    }

    /// Delete the rows this namespace wrote in the layout of earlier versions
    /// (`/cache/{ns}/...`, without the length prefix), which this version
    /// neither reads nor collects. Run it once after upgrading; it is cheap
    /// (two range clears and a key clear in one transaction) and safe to
    /// repeat. Returns `InvalidInput` for a namespace starting with two NUL
    /// bytes, whose old keys can overlap the current layout.
    #[cfg(any(feature = "rt-tokio", feature = "rt-glommio"))]
    pub async fn clear_legacy_layout(&self) -> std::io::Result<()> {
        check_legacy_ns(&self.ns)?;
        let loan = self.loan_async().await?;
        let trx = FDBTransaction::new(&loan)?;
        loop {
            let attempt = match stage_clear_legacy(&trx, &self.ns) {
                Ok(()) => trx.commit_async().await,
                Err(e) => Err(e),
            };
            match attempt {
                Ok(()) => return Ok(()),
                Err(e) => trx.retry_or_fail_async(e).await?,
            }
        }
    }

    /// Run GC forever. A pass that cleaned a bucket is followed by the next one
    /// after a short pause (`GC_CATCH_UP_PAUSE`), so a backlog drains without
    /// rewriting the checkpoint back to back, which would keep aborting
    /// concurrent `set`s; failures (a busy pool, FDB conflicts) are logged and
    /// retried after `interval` instead of stopping collection.
    #[cfg(feature = "rt-may")]
    pub fn run_gc_loop(&self, interval: Duration) -> std::io::Result<()> {
        loop {
            match self.gc_once() {
                Ok(true) => {
                    may::coroutine::sleep(GC_CATCH_UP_PAUSE);
                    continue;
                }
                Ok(false) => {}
                Err(e) => tracing::warn!("cache GC pass failed, retrying: {e}"),
            }
            may::coroutine::sleep(interval);
        }
    }

    /// Run GC forever. A pass that cleaned a bucket is followed by the next one
    /// after a short pause (`GC_CATCH_UP_PAUSE`), so a backlog drains without
    /// rewriting the checkpoint back to back, which would keep aborting
    /// concurrent `set`s; failures (a busy pool, FDB conflicts) are logged and
    /// retried after `interval` instead of stopping collection.
    #[cfg(any(feature = "rt-tokio", feature = "rt-glommio"))]
    pub async fn run_gc_loop(&self, interval: Duration) -> std::io::Result<()> {
        loop {
            match self.gc_once().await {
                Ok(true) => {
                    AsyncRuntime::current().sleep(GC_CATCH_UP_PAUSE).await;
                    continue;
                }
                Ok(false) => {}
                Err(e) => tracing::warn!("cache GC pass failed, retrying: {e}"),
            }
            AsyncRuntime::current().sleep(interval).await;
        }
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/database/fdb/cache_tests.rs"]
mod tests;
