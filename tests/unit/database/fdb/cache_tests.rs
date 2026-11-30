use super::*;
use crate::database::fdb::pool::FDBPool;
use std::{num::NonZeroU64, time::Duration};

#[allow(unused_variables)]
fn start_network_and_pool_sized(pool_size: u64) -> Option<FDBPool> {
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        return None;
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        let cluster = std::env::var("SIB_FDB_CLUSTER_FILE").unwrap_or_else(|_| {
            #[cfg(target_os = "macos")]
            {
                "/usr/local/etc/foundationdb/fdb.cluster".to_owned()
            }
            #[cfg(target_os = "linux")]
            {
                "/etc/foundationdb/fdb.cluster".to_owned()
            }
        });

        if !std::path::Path::new(&cluster).exists() {
            return None;
        }

        crate::database::fdb::test_shared::fdb_test_network_start().ok()?;

        let size = NonZeroU64::new(pool_size.max(1)).unwrap();
        let pool = FDBPool::new(cluster, size).ok()?;

        Some(pool)
    }
}

/// Start the FDB network with a small default pool (4 handles).
fn start_network_and_pool() -> Option<FDBPool> {
    start_network_and_pool_sized(4)
}

#[test]
fn ttl_key_round_trips_keys_with_slashes() {
    let ns = b"test_ns";
    let key = b"a/b/c";
    let bucket = 123_000;

    let ttl_key = k_ttl_for(ns, bucket, key);
    let data_key = data_key_from_ttl_key(ns, bucket, &ttl_key).expect("valid ttl key");

    assert_eq!(data_key, k_data_for(ns, key));
}

#[test]
fn ttl_key_round_trips_keys_starting_with_ff() {
    let ns = b"test_ns";
    let key = [0xFF, b'a', b'/', b'z'];
    let bucket = 456_000;

    let ttl_key = k_ttl_for(ns, bucket, &key);
    let data_key = data_key_from_ttl_key(ns, bucket, &ttl_key).expect("valid ttl key");

    assert_eq!(data_key, k_data_for(ns, &key));
}

#[test]
fn bucket_prefix_range_covers_ff_prefixed_user_keys() {
    let ns = b"test_ns";
    let bucket = 789_000;
    let key = [0xFF, b'a'];

    let (start, end) = pfx_bucket_for(ns, bucket).expect("finite prefix end");
    let ttl_key = k_ttl_for(ns, bucket, &key);

    assert!(ttl_key.as_slice() >= start.as_slice());
    assert!(ttl_key.as_slice() < end.as_slice());
}

#[test]
fn ttl_key_parser_rejects_wrong_bucket_and_malformed_lengths() {
    let ns = b"test_ns";
    let bucket = 123_000;
    let ttl_key = k_ttl_for(ns, bucket, b"key");

    assert!(data_key_from_ttl_key(ns, bucket + 1, &ttl_key).is_none());

    let mut malformed = ttl_key;
    malformed.truncate(malformed.len() - 1);
    assert!(data_key_from_ttl_key(ns, bucket, &malformed).is_none());
}

#[cfg(feature = "rt-tokio")]
#[tokio::test]
async fn cache_set_get_lazy_expire_and_gc() {
    let Some(pool) = start_network_and_pool() else {
        if cfg!(feature = "db-fdb") {
            panic!("live FoundationDB test requested, but no usable cluster was found");
        }
        return;
    };
    let cache = BucketTtlCache::new(pool.clone(), "test_cache");
    let mut cache = cache.clone();
    cache.bucket_ms = 200;
    cache.lazy_expiration_ms = 400;
    cache.gc_batch = 512;

    cache
        .set(b"k1", b"v1", Duration::from_millis(150))
        .await
        .expect("set");

    let v = cache.get(b"k1").await.expect("get");
    assert_eq!(v.as_deref(), Some(&b"v1"[..]));

    tokio::time::sleep(Duration::from_millis(260)).await;
    let v = cache.get(b"k1").await.expect("get after expire");
    assert!(v.is_none(), "lazy TTL should miss after expiry");

    for i in 0..8u8 {
        let k = [b't', i];
        let val = [b'v', i];
        cache
            .set(&k, &val, Duration::from_millis(150))
            .await
            .expect("set batch");
    }

    tokio::time::sleep(Duration::from_millis(700)).await;

    let cleaned = cache.gc_once().await.expect("gc_once");
    assert!(cleaned, "expected to clean one expired bucket");

    for i in 0..8u8 {
        let k = [b't', i];
        let v = cache.get(&k).await.expect("get after gc");
        assert!(v.is_none(), "post-GC value should be None for key {:?}", k);
    }
}

#[cfg(feature = "rt-tokio")]
#[tokio::test]
async fn gc_loop_survives_a_busy_pool_and_drains_a_backlog() {
    use crate::database::fdb::trans::FDBTransaction;

    let Some(pool) = start_network_and_pool_sized(1) else {
        if cfg!(feature = "db-fdb") {
            panic!("live FoundationDB test requested, but no usable cluster was found");
        }
        return;
    };
    let ns = format!("test_gc_loop_{}", now_ms());
    let mut cache = BucketTtlCache::new(pool.clone(), ns.as_bytes());
    cache.bucket_ms = 50;
    cache.lazy_expiration_ms = 0;
    // Passes give up on a busy pool quickly, so the loop below sees failures.
    cache.loan_timeout = Duration::from_millis(20);

    // Expired rows spread over several buckets.
    let keys: [&[u8]; 3] = [b"g0", b"g1", b"g2"];
    for key in keys {
        cache
            .set(key, b"v", Duration::from_millis(1))
            .await
            .expect("set");
        tokio::time::sleep(Duration::from_millis(60)).await;
    }

    // While the only handle is taken, every pass times out waiting for it; the
    // loop must keep running.
    let loan = pool.try_loan().expect("single pool handle");
    let busy = tokio::time::timeout(
        Duration::from_millis(150),
        cache.run_gc_loop(Duration::from_millis(20)),
    )
    .await;
    assert!(
        busy.is_err(),
        "GC loop exited while the pool was busy: {busy:?}"
    );
    drop(loan);

    // A long interval must not throttle a backlog: all buckets drain at once.
    let drained = tokio::time::timeout(
        Duration::from_secs(1),
        cache.run_gc_loop(Duration::from_secs(30)),
    )
    .await;
    assert!(drained.is_err(), "GC loop exited: {drained:?}");

    let loan = pool.try_loan().expect("pool handle");
    let trx = FDBTransaction::new(&loan).expect("transaction");
    for key in keys {
        let row = trx
            .get_async_value_optional(&k_data_for(ns.as_bytes(), key), true)
            .await
            .expect("get");
        assert!(row.is_none(), "expired row {key:?} was not collected");
    }
}

#[cfg(feature = "rt-tokio")]
#[tokio::test]
async fn cache_delete_removes_row() {
    let Some(pool) = start_network_and_pool() else {
        if cfg!(feature = "db-fdb") {
            panic!("live FoundationDB test requested, but no usable cluster was found");
        }
        return;
    };
    let cache = BucketTtlCache::new(pool.clone(), "test_delete");

    cache
        .set(b"delkey", b"val", Duration::from_secs(5))
        .await
        .expect("set");
    assert!(cache.get(b"delkey").await.unwrap().is_some());

    cache.delete(b"delkey").await.expect("delete");
    assert!(cache.get(b"delkey").await.unwrap().is_none());
}

#[cfg(feature = "rt-may")]
#[test]
fn cache_set_get_lazy_expire_and_gc() {
    let Some(pool) = start_network_and_pool() else {
        if cfg!(feature = "db-fdb") {
            panic!("live FoundationDB test requested, but no usable cluster was found");
        }
        return;
    };
    let cache = BucketTtlCache::new(pool.clone(), "test_cache");
    let mut cache = cache.clone();
    cache.bucket_ms = 200;
    cache.lazy_expiration_ms = 400;
    cache.gc_batch = 512;

    cache
        .set(b"k1", b"v1", Duration::from_millis(150))
        .expect("set");

    let v = cache.get(b"k1").expect("get");
    assert_eq!(v.as_deref(), Some(&b"v1"[..]));

    may::coroutine::sleep(Duration::from_millis(260));
    let v = cache.get(b"k1").expect("get after expire");
    assert!(v.is_none());

    for i in 0..8u8 {
        let k = [b'm', i];
        let val = [b'v', i];
        cache
            .set(&k, &val, Duration::from_millis(150))
            .expect("set batch");
    }

    may::coroutine::sleep(Duration::from_millis(700));

    let cleaned = cache.gc_once().expect("gc_once");
    assert!(cleaned, "expected to clean one expired bucket");

    for i in 0..8u8 {
        let k = [b'm', i];
        let v = cache.get(&k).expect("get after gc");
        assert!(v.is_none(), "post-GC value should be None for key {:?}", k);
    }
}

#[cfg(feature = "rt-may")]
#[test]
fn cache_delete_removes_row() {
    let Some(pool) = start_network_and_pool() else {
        if cfg!(feature = "db-fdb") {
            panic!("live FoundationDB test requested, but no usable cluster was found");
        }
        return;
    };
    let cache = BucketTtlCache::new(pool.clone(), "test_delete");

    cache
        .set(b"delkey", b"val", Duration::from_secs(5))
        .expect("set");
    assert!(cache.get(b"delkey").expect("get").is_some());

    cache.delete(b"delkey").expect("delete");
    assert!(cache.get(b"delkey").expect("get after delete").is_none());
}

#[cfg(feature = "rt-tokio")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cache_concurrent_async_ops() {
    const CONCURRENCY: u32 = 32;
    let Some(pool) = start_network_and_pool_sized(CONCURRENCY as u64 + 8) else {
        if cfg!(feature = "db-fdb") {
            panic!("live FoundationDB test requested, but no usable cluster was found");
        }
        return;
    };
    let cache = BucketTtlCache::new(pool, "test_concurrent");

    let mut writers = Vec::new();
    for i in 0..CONCURRENCY {
        let c = cache.clone();
        writers.push(tokio::spawn(async move {
            let k = format!("ck{i}");
            let v = format!("cv{i}");
            c.set(k.as_bytes(), v.as_bytes(), Duration::from_secs(30))
                .await
                .expect("concurrent set");
        }));
    }
    for w in writers {
        w.await.expect("writer task");
    }

    let mut readers = Vec::new();
    for i in 0..CONCURRENCY {
        let c = cache.clone();
        readers.push(tokio::spawn(async move {
            let k = format!("ck{i}");
            let want = format!("cv{i}");
            let got = c.get(k.as_bytes()).await.expect("concurrent get");
            assert_eq!(got.as_deref(), Some(want.as_bytes()));
        }));
    }
    for r in readers {
        r.await.expect("reader task");
    }

    for i in 0..CONCURRENCY {
        let k = format!("ck{i}");
        cache.delete(k.as_bytes()).await.expect("cleanup delete");
    }
}

/// Drop `get` futures while they are still pending, then keep using the cache. This
/// stresses the drop-while-pending path: the FDB callback may fire after the `Ready`
/// future and its `FDBFuture` have been dropped. It must never crash or corrupt state.
#[cfg(feature = "rt-tokio")]
#[tokio::test]
async fn cache_async_op_is_cancel_safe() {
    let Some(pool) = start_network_and_pool() else {
        if cfg!(feature = "db-fdb") {
            panic!("live FoundationDB test requested, but no usable cluster was found");
        }
        return;
    };
    let cache = BucketTtlCache::new(pool, "test_cancel");
    cache
        .set(b"cx", b"cy", Duration::from_secs(30))
        .await
        .expect("set");

    // A 1ns timeout almost always fires before the FDB round-trip completes, so the
    // `get` future is dropped mid-flight.
    for _ in 0..256 {
        let fut = cache.get(b"cx");
        let _ = tokio::time::timeout(Duration::from_nanos(1), fut).await;
    }

    // The cache must still be fully usable.
    let v = cache.get(b"cx").await.expect("get after cancels");
    assert_eq!(v.as_deref(), Some(&b"cy"[..]));
    cache.delete(b"cx").await.expect("cleanup");
}

#[cfg(feature = "rt-glommio")]
#[test]
fn cache_async_roundtrip_glommio() {
    let Some(pool) = start_network_and_pool() else {
        if cfg!(feature = "db-fdb") {
            panic!("live FoundationDB test requested, but no usable cluster was found");
        }
        return;
    };
    glommio::LocalExecutor::default().run(async move {
        let cache = BucketTtlCache::new(pool, "test_glommio");
        cache
            .set(b"gk", b"gv", Duration::from_secs(30))
            .await
            .expect("set");
        let v = cache.get(b"gk").await.expect("get");
        assert_eq!(v.as_deref(), Some(&b"gv"[..]));
        cache.delete(b"gk").await.expect("delete");
        assert!(cache.get(b"gk").await.expect("get after delete").is_none());
    });
}

#[cfg(feature = "rt-glommio")]
#[test]
fn cache_gc_glommio() {
    let Some(pool) = start_network_and_pool() else {
        if cfg!(feature = "db-fdb") {
            panic!("live FoundationDB test requested, but no usable cluster was found");
        }
        return;
    };
    glommio::LocalExecutor::default().run(async move {
        let mut cache = BucketTtlCache::new(pool, "test_glommio_gc");
        cache.bucket_ms = 200;
        cache.lazy_expiration_ms = 400;
        cache.gc_batch = 512;

        for i in 0..8u8 {
            let k = [b'g', i];
            let val = [b'v', i];
            cache
                .set(&k, &val, Duration::from_millis(150))
                .await
                .expect("set batch");
        }

        glommio::timer::sleep(Duration::from_millis(700)).await;

        let cleaned = cache.gc_once().await.expect("gc_once");
        assert!(cleaned, "expected to clean one expired bucket");

        for i in 0..8u8 {
            let k = [b'g', i];
            let v = cache.get(&k).await.expect("get after gc");
            assert!(v.is_none(), "post-GC value should be None for key {:?}", k);
        }
    });
}

fn seed_old_gc_record(pool: &FDBPool, ns: &[u8]) -> Vec<u8> {
    use crate::database::fdb::trans::FDBTransaction;
    let loan = pool.try_loan().unwrap();
    let trx = FDBTransaction::new(&loan).unwrap();
    // Well before the first GC run, with no checkpoint and no lazy get cleanup.
    let expiry = now_ms() - 600_000;
    let bucket = bucket_of(expiry, 1000);
    let data = k_data_for(ns, b"old");
    let mut value = expiry.to_be_bytes().to_vec();
    value.extend_from_slice(b"expired");
    trx.clear(&k_gc_checkpoint_for(ns));
    trx.set(&data, &value)
        .set(&k_ttl_for(ns, bucket, b"old"), b"")
        .commit_blocking()
        .unwrap();
    data
}

fn assert_gc_deleted_data(pool: &FDBPool, data: &[u8]) {
    use crate::database::fdb::trans::FDBTransaction;
    let loan = pool.try_loan().unwrap();
    let trx = FDBTransaction::new(&loan).unwrap();
    assert!(
        trx.get_blocking_value_optional(data, false)
            .unwrap()
            .is_none()
    );
}

#[cfg(feature = "rt-tokio")]
#[tokio::test]
async fn initial_gc_collects_oldest_stored_bucket() {
    let pool = start_network_and_pool().expect("test database");
    let ns = b"initial-gc-async";
    let data = seed_old_gc_record(&pool, ns);
    let mut cache = BucketTtlCache::new(pool.clone(), ns);
    cache.bucket_ms = 1000;
    assert!(cache.gc_once().await.unwrap());
    assert_gc_deleted_data(&pool, &data);
}

#[cfg(feature = "rt-may")]
#[test]
fn initial_gc_collects_oldest_stored_bucket() {
    let pool = start_network_and_pool().expect("test database");
    let ns = b"initial-gc-blocking";
    let data = seed_old_gc_record(&pool, ns);
    let mut cache = BucketTtlCache::new(pool.clone(), ns);
    cache.bucket_ms = 1000;
    assert!(cache.gc_once().unwrap());
    assert_gc_deleted_data(&pool, &data);
}

/// Seed an expired record, then a checkpoint far behind its bucket.
fn seed_gc_record_behind_old_checkpoint(pool: &FDBPool, ns: &[u8]) -> Vec<u8> {
    use crate::database::fdb::trans::FDBTransaction;
    let data = seed_old_gc_record(pool, ns);
    let loan = pool.try_loan().unwrap();
    let trx = FDBTransaction::new(&loan).unwrap();
    trx.set(&k_gc_checkpoint_for(ns), &1000u64.to_be_bytes())
        .commit_blocking()
        .unwrap();
    data
}

#[cfg(feature = "rt-tokio")]
#[tokio::test]
async fn gc_skips_empty_buckets_after_the_checkpoint() {
    let pool = start_network_and_pool().expect("test database");
    let ns = b"gc-skip-async";
    let data = seed_gc_record_behind_old_checkpoint(&pool, ns);
    let mut cache = BucketTtlCache::new(pool.clone(), ns);
    cache.bucket_ms = 1000;
    assert!(cache.gc_once().await.unwrap());
    assert_gc_deleted_data(&pool, &data);
}

#[cfg(feature = "rt-may")]
#[test]
fn gc_skips_empty_buckets_after_the_checkpoint() {
    let pool = start_network_and_pool().expect("test database");
    let ns = b"gc-skip-blocking";
    let data = seed_gc_record_behind_old_checkpoint(&pool, ns);
    let mut cache = BucketTtlCache::new(pool.clone(), ns);
    cache.bucket_ms = 1000;
    assert!(cache.gc_once().unwrap());
    assert_gc_deleted_data(&pool, &data);
}

/// Seed `count` expired rows into one old bucket in a single transaction.
fn seed_expired_bucket(pool: &FDBPool, ns: &[u8], count: usize) -> (u64, Vec<Vec<u8>>) {
    use crate::database::fdb::trans::FDBTransaction;
    let loan = pool.try_loan().unwrap();
    let trx = FDBTransaction::new(&loan).unwrap();
    let expiry = now_ms() - 600_000;
    let bucket = bucket_of(expiry, 1000);
    let mut value = expiry.to_be_bytes().to_vec();
    value.extend_from_slice(b"expired");
    trx.clear(&k_gc_checkpoint_for(ns));
    let mut data_keys = Vec::with_capacity(count);
    for i in 0..count {
        let key = format!("row-{i}");
        let data = k_data_for(ns, key.as_bytes());
        trx.set(&data, &value)
            .set(&k_ttl_for(ns, bucket, key.as_bytes()), b"");
        data_keys.push(data);
    }
    trx.commit_blocking().unwrap();
    (bucket, data_keys)
}

/// Every seeded data row and every TTL row of `bucket` must be gone.
fn assert_bucket_collected(pool: &FDBPool, ns: &[u8], bucket: u64, data_keys: &[Vec<u8>]) {
    use crate::database::fdb::trans::FDBTransaction;
    let loan = pool.try_loan().unwrap();
    let trx = FDBTransaction::new(&loan).unwrap();
    let values = trx.get_many_blocking(data_keys, true).unwrap();
    assert!(
        values.iter().all(Option::is_none),
        "expired data rows remain"
    );
    let (start, end) = pfx_bucket_for(ns, bucket).unwrap();
    let (rows, _) = trx
        .get_range_blocking(&crate::database::fdb::trans::FDBRange::exact_prefix(
            &start, &end, 10,
        ))
        .unwrap();
    assert!(rows.is_empty(), "TTL rows remain");
}

#[cfg(feature = "rt-tokio")]
#[tokio::test]
async fn gc_collects_a_bucket_over_several_batches() {
    let pool = start_network_and_pool().expect("test database");
    let ns = format!("gc-batches-async-{}", now_ms());
    let (bucket, data_keys) = seed_expired_bucket(&pool, ns.as_bytes(), 1_250);
    let mut cache = BucketTtlCache::new(pool.clone(), ns.as_bytes());
    cache.bucket_ms = 1000;
    cache.gc_batch = 500;
    assert!(cache.gc_once().await.unwrap());
    assert_bucket_collected(&pool, ns.as_bytes(), bucket, &data_keys);
}

#[cfg(feature = "rt-may")]
#[test]
fn gc_collects_a_bucket_over_several_batches() {
    let pool = start_network_and_pool().expect("test database");
    let ns = format!("gc-batches-blocking-{}", now_ms());
    let (bucket, data_keys) = seed_expired_bucket(&pool, ns.as_bytes(), 1_250);
    let mut cache = BucketTtlCache::new(pool.clone(), ns.as_bytes());
    cache.bucket_ms = 1000;
    cache.gc_batch = 500;
    assert!(cache.gc_once().unwrap());
    assert_bucket_collected(&pool, ns.as_bytes(), bucket, &data_keys);
}

/// GC reads data rows with snapshot reads. A row refreshed by `set` after that
/// read must make the GC commit conflict instead of being deleted.
#[test]
fn gc_batch_conflicts_with_a_concurrent_refresh() {
    use crate::database::fdb::trans::{FDBRange, FDBTransaction, fdb_error_code};
    let pool = start_network_and_pool().expect("test database");
    let ns = format!("gc-conflict-{}", now_ms());
    let (bucket, data_keys) = seed_expired_bucket(&pool, ns.as_bytes(), 1);
    let (start, end) = pfx_bucket_for(ns.as_bytes(), bucket).unwrap();
    let gc_loan = pool.try_loan().unwrap();
    let writer_loan = pool.try_loan().unwrap();

    let gc = FDBTransaction::new(&gc_loan).unwrap();
    let (rows, _) = gc
        .get_range_blocking(&FDBRange::exact_prefix(&start, &end, 10))
        .unwrap();
    let targets = gc_targets(ns.as_bytes(), bucket, &rows);
    let values = gc.get_many_blocking(&targets, true).unwrap();

    // A concurrent `set` refreshes the row after GC read it as expired.
    let mut fresh = (now_ms() + 600_000).to_be_bytes().to_vec();
    fresh.extend_from_slice(b"fresh");
    let writer = FDBTransaction::new(&writer_loan).unwrap();
    writer.set(&data_keys[0], &fresh).commit_blocking().unwrap();

    stage_gc_batch(&gc, &rows, &targets, &values, now_ms()).unwrap();
    let error = gc
        .commit_blocking()
        .expect_err("GC must not delete a refreshed row");
    assert_eq!(fdb_error_code(&error), Some(1020), "{error}");

    let check = FDBTransaction::new(&gc_loan).unwrap();
    assert_eq!(
        check
            .get_blocking_value_optional(&data_keys[0], true)
            .unwrap(),
        Some(fresh)
    );
}

#[test]
fn expiry_check_reclaims_malformed_rows() {
    let now = 1_000;
    assert!(is_expired(&999u64.to_be_bytes(), now));
    assert!(is_expired(&1_000u64.to_be_bytes(), now));
    assert!(!is_expired(&1_001u64.to_be_bytes(), now));
    assert!(is_expired(b"short", now));
}

#[test]
fn gc_start_bucket_follows_the_checkpoint() {
    assert_eq!(gc_start_bucket(None, 1000), 0);
    assert_eq!(gc_start_bucket(Some(b"bad".to_vec()), 1000), 0);
    assert_eq!(
        gc_start_bucket(Some(5_000u64.to_be_bytes().to_vec()), 1000),
        6_000
    );
}

#[cfg(feature = "rt-tokio")]
#[tokio::test]
async fn cache_ops_wait_for_a_busy_pool() {
    let Some(pool) = start_network_and_pool_sized(1) else {
        panic!("live FoundationDB test requested, but no usable cluster was found");
    };
    let cache = BucketTtlCache::new(pool.clone(), "test_busy_pool");

    // The only handle is busy for 100 ms; `set` waits for it instead of failing.
    let releaser = {
        let pool = pool.clone();
        let (held_tx, held_rx) = tokio::sync::oneshot::channel();
        let handle = std::thread::spawn(move || {
            let loan = pool.try_loan().expect("single pool handle");
            let _ = held_tx.send(());
            std::thread::sleep(Duration::from_millis(100));
            drop(loan);
        });
        held_rx.await.unwrap();
        handle
    };
    cache
        .set(b"busy", b"v", Duration::from_secs(30))
        .await
        .expect("set waits for the busy handle");
    releaser.join().unwrap();

    // A handle that stays busy past `loan_timeout` fails the operation.
    let mut short = cache.clone();
    short.loan_timeout = Duration::from_millis(20);
    let loan = pool.try_loan().unwrap();
    let error = short.get(b"busy").await.expect_err("pool stays busy");
    assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
    drop(loan);

    assert_eq!(
        cache.get(b"busy").await.unwrap().as_deref(),
        Some(&b"v"[..])
    );
    cache.delete(b"busy").await.unwrap();
}

#[cfg(feature = "rt-may")]
#[test]
fn cache_ops_wait_for_a_busy_pool() {
    let Some(pool) = start_network_and_pool_sized(1) else {
        panic!("live FoundationDB test requested, but no usable cluster was found");
    };
    let cache = BucketTtlCache::new(pool.clone(), "test_busy_pool_blocking");

    // The only handle is busy for 100 ms; `set` waits for it instead of failing.
    let (held_tx, held_rx) = std::sync::mpsc::channel();
    let releaser = {
        let pool = pool.clone();
        std::thread::spawn(move || {
            let loan = pool.try_loan().expect("single pool handle");
            held_tx.send(()).unwrap();
            std::thread::sleep(Duration::from_millis(100));
            drop(loan);
        })
    };
    held_rx.recv().unwrap();
    cache
        .set(b"busy", b"v", Duration::from_secs(30))
        .expect("set waits for the busy handle");
    releaser.join().unwrap();

    // A handle that stays busy past `loan_timeout` fails the operation.
    let mut short = cache.clone();
    short.loan_timeout = Duration::from_millis(20);
    let loan = pool.try_loan().unwrap();
    let error = short.get(b"busy").expect_err("pool stays busy");
    assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
    drop(loan);

    assert_eq!(cache.get(b"busy").unwrap().as_deref(), Some(&b"v"[..]));
    cache.delete(b"busy").unwrap();
}
