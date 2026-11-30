//! Layout:
//!   /cache/{ns}/data/{key}                -> [expiry_be(8) | value...]
//!   /cache/{ns}/ttl/{bucket_be(8)}{key_len_be(4)}{key} -> ""
//!   /cache/{ns}/gc/last_bucket            -> bucket_be(8)

use crate::database::fdb::{
    db::FDB,
    pool::{FDBPool, Loan},
    trans::{FDBKeyValue, FDBRange, FDBTransaction},
};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[inline]
fn now_ms() -> u64 {
    (SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()) as u64
}

const ROOT_PFX: &[u8] = b"/cache/";
const DATA_SEG: &[u8] = b"/data/";
const TTL_SEG: &[u8] = b"/ttl/";
const GC_LAST: &[u8] = b"/gc/last_bucket";

#[inline]
fn bucket_of(ts_ms: u64, bucket_ms: u64) -> u64 {
    (ts_ms / bucket_ms) * bucket_ms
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

#[inline]
fn k_data_for(ns: &[u8], key: &[u8]) -> Vec<u8> {
    let mut k = Vec::with_capacity(ROOT_PFX.len() + ns.len() + DATA_SEG.len() + key.len());
    k.extend_from_slice(ROOT_PFX);
    k.extend_from_slice(ns);
    k.extend_from_slice(DATA_SEG);
    k.extend_from_slice(key);
    k
}

#[inline]
fn ttl_bucket_prefix(ns: &[u8], bucket: u64) -> Vec<u8> {
    let mut k = Vec::with_capacity(ROOT_PFX.len() + ns.len() + TTL_SEG.len() + 8);
    k.extend_from_slice(ROOT_PFX);
    k.extend_from_slice(ns);
    k.extend_from_slice(TTL_SEG);
    k.extend_from_slice(&bucket.to_be_bytes());
    k
}

#[inline]
fn k_ttl_for(ns: &[u8], bucket: u64, key: &[u8]) -> Vec<u8> {
    let mut k = ttl_bucket_prefix(ns, bucket);
    k.extend_from_slice(&(key.len() as u32).to_be_bytes());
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
    let mut k = Vec::with_capacity(ROOT_PFX.len() + ns.len() + GC_LAST.len());
    k.extend_from_slice(ROOT_PFX);
    k.extend_from_slice(ns);
    k.extend_from_slice(GC_LAST);
    k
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

/// The first TTL row in bucket `from` or later.
fn next_ttl_range(
    ns: &[u8],
    from: u64,
) -> std::io::Result<crate::database::fdb::trans::FDBOwnedRange> {
    let mut prefix = ROOT_PFX.to_vec();
    prefix.extend_from_slice(ns);
    prefix.extend_from_slice(TTL_SEG);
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
    let offset = ROOT_PFX.len() + ns.len() + TTL_SEG.len();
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
            trx.clear(kd);
        }
    }
    for (k_ttl, _) in rows {
        trx.clear(k_ttl);
    }
    Ok(())
}

#[derive(Clone)]
pub struct BucketTtlCache {
    pool: FDBPool,
    ns: Vec<u8>,
    /// GC granularity (default 60s)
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

    #[cfg(feature = "rt-may")]
    #[inline]
    fn bucket_of(&self, ts_ms: u64) -> u64 {
        bucket_of(ts_ms, self.bucket_ms)
    }

    #[inline]
    fn k_data(&self, key: &[u8]) -> Vec<u8> {
        k_data_for(&self.ns, key)
    }

    #[cfg(feature = "rt-may")]
    #[inline]
    fn k_ttl(&self, bucket: u64, key: &[u8]) -> Vec<u8> {
        k_ttl_for(&self.ns, bucket, key)
    }

    #[cfg(feature = "rt-may")]
    #[inline]
    fn pfx_bucket(&self, bucket: u64) -> Option<(Vec<u8>, Vec<u8>)> {
        pfx_bucket_for(&self.ns, bucket)
    }

    #[cfg(feature = "rt-may")]
    #[inline]
    fn k_gc_checkpoint(&self) -> Vec<u8> {
        k_gc_checkpoint_for(&self.ns)
    }

    /// The range-read limit of one GC batch.
    #[inline]
    fn gc_limit(&self) -> i32 {
        i32::try_from(self.gc_batch).unwrap_or(i32::MAX).max(1)
    }

    /// Wait up to `loan_timeout` for a pool handle.
    #[cfg(feature = "rt-may")]
    fn loan_blocking(&self) -> std::io::Result<Loan<'_, FDB>> {
        self.pool.loan_blocking(self.loan_timeout)
    }

    /// Wait up to `loan_timeout` for a pool handle.
    #[cfg(all(feature = "rt-glommio", target_os = "linux"))]
    async fn loan_async(&self) -> std::io::Result<Loan<'_, FDB>> {
        self.pool.loan_glommio(self.loan_timeout).await
    }

    /// Wait up to `loan_timeout` for a pool handle.
    #[cfg(all(
        feature = "rt-tokio",
        not(all(feature = "rt-glommio", target_os = "linux"))
    ))]
    async fn loan_async(&self) -> std::io::Result<Loan<'_, FDB>> {
        self.pool.loan(self.loan_timeout).await
    }

    /// No async timer to wait with: take a free handle or fail.
    #[cfg(all(
        feature = "rt-glommio",
        not(feature = "rt-tokio"),
        not(target_os = "linux")
    ))]
    async fn loan_async(&self) -> std::io::Result<Loan<'_, FDB>> {
        self.pool
            .try_loan()
            .ok_or_else(|| std::io::Error::other("no FDB handle in pool"))
    }

    #[cfg(any(feature = "rt-tokio", feature = "rt-glommio"))]
    pub async fn set(&self, key: &[u8], value: &[u8], ttl: Duration) -> std::io::Result<()> {
        let loan = self.loan_async().await?;
        let exp_ms = now_ms().saturating_add(ttl.as_millis() as u64);
        let bucket = bucket_of(exp_ms, self.bucket_ms);
        let kd = k_data_for(&self.ns, key);
        let kt = k_ttl_for(&self.ns, bucket, key);

        let mut payload = Vec::with_capacity(8 + value.len());
        payload.extend_from_slice(&exp_ms.to_be_bytes());
        payload.extend_from_slice(value);

        let trx = FDBTransaction::new(&loan)?;
        loop {
            trx.set(&kd, &payload);
            trx.set(&kt, b"");
            match trx.commit_async().await {
                Ok(()) => return Ok(()),
                Err(e) => trx.retry_or_fail_async(e).await?,
            }
        }
    }

    #[cfg(feature = "rt-may")]
    pub fn set(&self, key: &[u8], value: &[u8], ttl: Duration) -> std::io::Result<()> {
        let loan = self.loan_blocking()?;
        let exp_ms = now_ms().saturating_add(ttl.as_millis() as u64);
        let bucket = self.bucket_of(exp_ms);

        let kd = self.k_data(key);
        let kt = self.k_ttl(bucket, key);

        let mut payload = Vec::with_capacity(8 + value.len());
        payload.extend_from_slice(&exp_ms.to_be_bytes());
        payload.extend_from_slice(value);

        let trx = FDBTransaction::new(&loan)?;
        loop {
            trx.set(&kd, &payload);
            trx.set(&kt, b"");
            match trx.commit_blocking() {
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
                trx.clear(&kd);
                let _ = trx.commit_blocking();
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
                trx.clear(&kd);
                let _ = trx.commit_async().await;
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
            trx.clear(&kd);
            match trx.commit_blocking() {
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
            trx.clear(&kd);
            match trx.commit_async().await {
                Ok(()) => return Ok(()),
                Err(e) => trx.retry_or_fail_async(e).await?,
            }
        }
    }

    /// Collect the oldest expired bucket, if any. Returns whether one was collected.
    ///
    /// Each batch of `gc_batch` TTL rows is its own short transaction, retried
    /// with `on_error`, so a failure keeps the progress of earlier batches and
    /// the pool handle goes back between batches.
    #[cfg(feature = "rt-may")]
    pub fn gc_once(&self) -> std::io::Result<bool> {
        let now = now_ms();
        let limit = self.bucket_of(now.saturating_sub(self.lazy_expiration_ms));
        let k_gc = self.k_gc_checkpoint();

        let candidate = {
            let loan = self.loan_blocking()?;
            let trx = FDBTransaction::new(&loan)?;
            loop {
                match self.next_gc_bucket_blocking(&trx, &k_gc) {
                    Ok(candidate) => break candidate,
                    Err(e) => trx.retry_or_fail_blocking(e)?,
                }
            }
        };
        let Some(candidate) = candidate.filter(|&bucket| bucket < limit) else {
            return Ok(false);
        };
        let Some((start, end)) = self.pfx_bucket(candidate) else {
            return Ok(false);
        };

        loop {
            let loan = self.loan_blocking()?;
            let trx = FDBTransaction::new(&loan)?;
            let more = loop {
                let attempt = self
                    .gc_batch_blocking(&trx, candidate, &start, &end, now)
                    .and_then(|more| trx.commit_blocking().map(|()| more));
                match attempt {
                    Ok(more) => break more,
                    Err(e) => trx.retry_or_fail_blocking(e)?,
                }
            };
            if !more {
                break;
            }
        }

        // Tidy the bucket and move the checkpoint past it.
        let loan = self.loan_blocking()?;
        let trx = FDBTransaction::new(&loan)?;
        loop {
            trx.clear_range(&start, &end);
            trx.set(&k_gc, &candidate.to_be_bytes());
            match trx.commit_blocking() {
                Ok(()) => return Ok(true),
                Err(e) => trx.retry_or_fail_blocking(e)?,
            }
        }
    }

    /// The oldest stored bucket after the GC checkpoint.
    #[cfg(feature = "rt-may")]
    fn next_gc_bucket_blocking(
        &self,
        trx: &FDBTransaction,
        k_gc: &[u8],
    ) -> std::io::Result<Option<u64>> {
        let last = trx.get_blocking_value_optional(k_gc, true)?;
        let from = gc_start_bucket(last, self.bucket_ms);
        // Jump to the next stored bucket instead of stepping through empty ones.
        let (rows, _) = trx.get_owned_range_blocking(&next_ttl_range(&self.ns, from)?)?;
        oldest_bucket(&self.ns, &rows)
    }

    /// Stage the next batch of `bucket`; returns whether rows remain after it.
    #[cfg(feature = "rt-may")]
    fn gc_batch_blocking(
        &self,
        trx: &FDBTransaction,
        bucket: u64,
        start: &[u8],
        end: &[u8],
        now: u64,
    ) -> std::io::Result<bool> {
        let range = FDBRange::exact_prefix(start, end, self.gc_limit());
        let (rows, more) = trx.get_range_blocking(&range)?;
        let targets = gc_targets(&self.ns, bucket, &rows);
        let values = trx.get_many_blocking(&targets, true)?;
        stage_gc_batch(trx, &rows, &targets, &values, now)?;
        Ok(more)
    }

    /// Collect the oldest expired bucket, if any. Returns whether one was collected.
    ///
    /// Each batch of `gc_batch` TTL rows is its own short transaction, retried
    /// with `on_error`, so a failure keeps the progress of earlier batches and
    /// the pool handle goes back between batches.
    #[cfg(any(feature = "rt-tokio", feature = "rt-glommio"))]
    pub async fn gc_once(&self) -> std::io::Result<bool> {
        let ns = &self.ns;
        let now = now_ms();
        let limit = bucket_of(now.saturating_sub(self.lazy_expiration_ms), self.bucket_ms);
        let k_gc = k_gc_checkpoint_for(ns);

        let candidate = {
            let loan = self.loan_async().await?;
            let trx = FDBTransaction::new(&loan)?;
            loop {
                match self.next_gc_bucket_async(&trx, &k_gc).await {
                    Ok(candidate) => break candidate,
                    Err(e) => trx.retry_or_fail_async(e).await?,
                }
            }
        };
        let Some(candidate) = candidate.filter(|&bucket| bucket < limit) else {
            return Ok(false);
        };
        let Some((start, end)) = pfx_bucket_for(ns, candidate) else {
            return Ok(false);
        };

        loop {
            let loan = self.loan_async().await?;
            let trx = FDBTransaction::new(&loan)?;
            let more = loop {
                let attempt = match self
                    .gc_batch_async(&trx, candidate, &start, &end, now)
                    .await
                {
                    Ok(more) => trx.commit_async().await.map(|()| more),
                    Err(e) => Err(e),
                };
                match attempt {
                    Ok(more) => break more,
                    Err(e) => trx.retry_or_fail_async(e).await?,
                }
            };
            if !more {
                break;
            }
        }

        // Tidy the bucket and move the checkpoint past it.
        let loan = self.loan_async().await?;
        let trx = FDBTransaction::new(&loan)?;
        loop {
            trx.clear_range(&start, &end);
            trx.set(&k_gc, &candidate.to_be_bytes());
            match trx.commit_async().await {
                Ok(()) => return Ok(true),
                Err(e) => trx.retry_or_fail_async(e).await?,
            }
        }
    }

    /// The oldest stored bucket after the GC checkpoint.
    #[cfg(any(feature = "rt-tokio", feature = "rt-glommio"))]
    async fn next_gc_bucket_async(
        &self,
        trx: &FDBTransaction,
        k_gc: &[u8],
    ) -> std::io::Result<Option<u64>> {
        let last = trx.get_async_value_optional(k_gc, true).await?;
        let from = gc_start_bucket(last, self.bucket_ms);
        // Jump to the next stored bucket instead of stepping through empty ones.
        let (rows, _) = trx
            .get_owned_range_async(&next_ttl_range(&self.ns, from)?)
            .await?;
        oldest_bucket(&self.ns, &rows)
    }

    /// Stage the next batch of `bucket`; returns whether rows remain after it.
    #[cfg(any(feature = "rt-tokio", feature = "rt-glommio"))]
    async fn gc_batch_async(
        &self,
        trx: &FDBTransaction,
        bucket: u64,
        start: &[u8],
        end: &[u8],
        now: u64,
    ) -> std::io::Result<bool> {
        let range = FDBRange::exact_prefix(start, end, self.gc_limit());
        let (rows, more) = trx.get_range_async(&range).await?;
        let targets = gc_targets(&self.ns, bucket, &rows);
        let values = trx.get_many_async(&targets, true).await?;
        stage_gc_batch(trx, &rows, &targets, &values, now)?;
        Ok(more)
    }

    /// Run GC forever. A pass that cleaned a bucket is followed immediately by the
    /// next one, so a backlog drains; failures (a busy pool, FDB conflicts) are
    /// logged and retried after `interval` instead of stopping collection.
    #[cfg(feature = "rt-may")]
    pub fn run_gc_loop(&self, interval: Duration) -> std::io::Result<()> {
        loop {
            match self.gc_once() {
                Ok(true) => continue,
                Ok(false) => {}
                Err(e) => tracing::warn!("cache GC pass failed, retrying: {e}"),
            }
            may::coroutine::sleep(interval);
        }
    }

    /// Run GC forever. A pass that cleaned a bucket is followed immediately by the
    /// next one, so a backlog drains; failures (a busy pool, FDB conflicts) are
    /// logged and retried after `interval` instead of stopping collection.
    #[cfg(any(feature = "rt-tokio", feature = "rt-glommio"))]
    pub async fn run_gc_loop(&self, interval: Duration) -> std::io::Result<()> {
        loop {
            match self.gc_once().await {
                Ok(true) => continue,
                Ok(false) => {}
                Err(e) => tracing::warn!("cache GC pass failed, retrying: {e}"),
            }
            // Runtime-specific sleep (glommio has no tokio reactor).
            #[cfg(all(feature = "rt-tokio", not(feature = "rt-glommio")))]
            tokio::time::sleep(interval).await;
            #[cfg(all(feature = "rt-glommio", target_os = "linux"))]
            glommio::timer::sleep(interval).await;
        }
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/database/fdb/cache_tests.rs"]
mod tests;
