use super::*;
use crate::database::fdb::pool::FDBPool;
use crate::database::fdb::test_shared::unique_name;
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

/// Namespace "a" with key "x/data/k" must not alias namespace "a/data/x"
/// with key "k", and no namespace's keys may fall inside another's prefix.
#[test]
fn namespaces_cannot_alias_each_other() {
    assert_ne!(k_data_for(b"a", b"x/data/k"), k_data_for(b"a/data/x", b"k"));
    let (a_start, a_end) = pfx_bucket_for(b"a", 0).unwrap();
    for other in [&b"a/data/x"[..], b"a/ttl/", b"ab", b""] {
        for key in [
            k_data_for(other, b"k"),
            k_ttl_for(other, 0, b"k"),
            k_gc_checkpoint_for(other),
        ] {
            assert!(!key.starts_with(&ns_key(b"a", b"", 0)), "{key:?}");
            assert!(key < a_start || key >= a_end, "{key:?}");
        }
    }
    // The documented layout: /cache/{ns_len_be(4)}{ns}/data/{key}.
    assert_eq!(
        k_data_for(b"ns", b"k"),
        b"/cache/\0\0\0\x02ns/data/k".to_vec()
    );
}

/// The old layout's ranges of a namespace never reach a key of the current
/// layout, except for a namespace that starts with two NUL bytes, which
/// `clear_legacy_layout` refuses.
#[test]
fn legacy_ranges_overlap_the_current_layout_only_for_refused_namespaces() {
    // Two NULs then a length and a name spell another namespace's current keys.
    let spoof = b"\0\0\0\x05hello";
    assert!(k_data_for(b"hello", b"k").starts_with(&legacy_key(spoof, DATA_SEG)));
    assert_eq!(
        check_legacy_ns(spoof).unwrap_err().kind(),
        std::io::ErrorKind::InvalidInput
    );
    // Any other namespace: its old prefix has a non-zero byte where every
    // current key has the zero high bytes of its namespace length.
    for ns in [&b""[..], b"a", b"\0", b"\0a", b"a\0\0", b"ns", b"\xff\xff"] {
        assert!(check_legacy_ns(ns).is_ok(), "{ns:?}");
        let old = legacy_key(ns, DATA_SEG);
        let current = ns_key(b"hello", b"", 0);
        let width = old.len().min(current.len());
        assert_ne!(old[..width], current[..width], "{ns:?}");
        // The two high length bytes of any real namespace are zero.
        assert!(old[ROOT_PFX.len()..ROOT_PFX.len() + 2] != [0, 0], "{ns:?}");
    }
}

/// Seed rows of the old layout for `ns`, without the length prefix.
fn seed_legacy_rows(pool: &FDBPool, ns: &[u8]) -> Vec<Vec<u8>> {
    use crate::database::fdb::trans::FDBTransaction;
    let loan = pool.try_loan().unwrap();
    let trx = FDBTransaction::new(&loan).unwrap();
    let mut data = legacy_key(ns, DATA_SEG);
    data.extend_from_slice(b"k");
    let mut ttl = legacy_key(ns, TTL_SEG);
    ttl.extend_from_slice(&1_000u64.to_be_bytes());
    ttl.extend_from_slice(&1u32.to_be_bytes());
    ttl.extend_from_slice(b"k");
    let gc = legacy_key(ns, GC_LAST);
    for key in [&data, &ttl, &gc] {
        trx.set(key, b"old").unwrap();
    }
    trx.commit_blocking().unwrap();
    vec![data, ttl, gc]
}

fn present(pool: &FDBPool, keys: &[Vec<u8>]) -> Vec<bool> {
    use crate::database::fdb::trans::FDBTransaction;
    let loan = pool.try_loan().unwrap();
    let trx = FDBTransaction::new(&loan).unwrap();
    trx.get_many_blocking(keys, true)
        .unwrap()
        .iter()
        .map(Option::is_some)
        .collect()
}

/// Seed old rows of `ns` and of another namespace, and a current row of `ns`;
/// returns (old rows of `ns`, rows that must survive).
fn seed_legacy_fixture(pool: &FDBPool, ns: &str) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    use crate::database::fdb::trans::FDBTransaction;
    let old = seed_legacy_rows(pool, ns.as_bytes());
    let mut keep = seed_legacy_rows(pool, format!("{ns}-other").as_bytes());
    let current = k_data_for(ns.as_bytes(), b"k");
    let loan = pool.try_loan().unwrap();
    let trx = FDBTransaction::new(&loan).unwrap();
    trx.set(&current, b"current")
        .unwrap()
        .commit_blocking()
        .unwrap();
    keep.push(current);
    (old, keep)
}

#[test]
fn clearing_the_legacy_layout_keeps_current_rows_and_other_namespaces() {
    use crate::database::fdb::trans::FDBTransaction;
    let pool = start_network_and_pool().expect("test database");
    let ns = unique_name("legacy");
    let (old, keep) = seed_legacy_fixture(&pool, &ns);
    assert!(present(&pool, &old).iter().all(|&p| p));
    let loan = pool.try_loan().unwrap();
    let trx = FDBTransaction::new(&loan).unwrap();
    stage_clear_legacy(&trx, ns.as_bytes()).unwrap();
    trx.commit_blocking().unwrap();
    assert!(present(&pool, &old).iter().all(|&p| !p), "old rows remain");
    assert!(
        present(&pool, &keep).iter().all(|&p| p),
        "other rows cleared"
    );
}

#[cfg(feature = "rt-tokio")]
#[tokio::test]
async fn clear_legacy_layout_deletes_old_rows() {
    let pool = start_network_and_pool().expect("test database");
    let ns = unique_name("legacy-async");
    let (old, keep) = seed_legacy_fixture(&pool, &ns);
    let cache = BucketTtlCache::new(pool.clone(), &ns);
    cache.clear_legacy_layout().await.unwrap();
    // Repeating it is harmless.
    cache.clear_legacy_layout().await.unwrap();
    assert!(present(&pool, &old).iter().all(|&p| !p), "old rows remain");
    assert!(
        present(&pool, &keep).iter().all(|&p| p),
        "other rows cleared"
    );
    let refused = BucketTtlCache::new(pool, b"\0\0\0\x01x");
    assert_eq!(
        refused.clear_legacy_layout().await.unwrap_err().kind(),
        std::io::ErrorKind::InvalidInput
    );
}

#[cfg(feature = "rt-may")]
#[test]
fn clear_legacy_layout_deletes_old_rows() {
    let pool = start_network_and_pool().expect("test database");
    let ns = unique_name("legacy-blocking");
    let (old, keep) = seed_legacy_fixture(&pool, &ns);
    let cache = BucketTtlCache::new(pool.clone(), &ns);
    cache.clear_legacy_layout().unwrap();
    cache.clear_legacy_layout().unwrap();
    assert!(present(&pool, &old).iter().all(|&p| !p), "old rows remain");
    assert!(
        present(&pool, &keep).iter().all(|&p| p),
        "other rows cleared"
    );
    let refused = BucketTtlCache::new(pool, b"\0\0\0\x01x");
    assert_eq!(
        refused.clear_legacy_layout().unwrap_err().kind(),
        std::io::ErrorKind::InvalidInput
    );
}

#[test]
fn zero_bucket_size_is_an_error_not_a_panic() {
    let error = bucket_of(1_000, 0).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    assert!(ttl_bucket(1_000, None, 0).is_err());
    assert_eq!(bucket_of(1_999, 1_000).unwrap(), 1_000);
}

#[test]
fn ttl_bucket_never_falls_at_or_below_the_checkpoint() {
    // No checkpoint: the expiry's own bucket.
    assert_eq!(ttl_bucket(5_500, None, 1_000).unwrap(), 5_000);
    // Checkpoint behind the expiry: unchanged.
    let cp = Some(2_000u64.to_be_bytes().to_vec());
    assert_eq!(ttl_bucket(5_500, cp, 1_000).unwrap(), 5_000);
    // A lagging writer whose expiry falls in an already collected bucket.
    let cp = Some(9_000u64.to_be_bytes().to_vec());
    assert_eq!(ttl_bucket(5_500, cp.clone(), 1_000).unwrap(), 10_000);
    assert_eq!(ttl_bucket(9_000, cp, 1_000).unwrap(), 10_000);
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
    let ns = unique_name("test_cache");
    let cache = BucketTtlCache::new(pool.clone(), &ns);
    let mut cache = cache.clone();
    cache.bucket_ms = 200;
    cache.lazy_expiration_ms = 400;
    cache.gc_batch = 512;

    // Long enough that the first read lands before expiry on a loaded host.
    cache
        .set(b"k1", b"v1", Duration::from_millis(500))
        .await
        .expect("set");

    let v = cache.get(b"k1").await.expect("get");
    assert_eq!(v.as_deref(), Some(&b"v1"[..]));

    tokio::time::sleep(Duration::from_millis(600)).await;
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
    let ns = unique_name("test_gc_loop");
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
    let cache = BucketTtlCache::new(pool.clone(), unique_name("test_delete"));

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
    let ns = unique_name("test_cache");
    let cache = BucketTtlCache::new(pool.clone(), &ns);
    let mut cache = cache.clone();
    cache.bucket_ms = 200;
    cache.lazy_expiration_ms = 400;
    cache.gc_batch = 512;

    // Long enough that the first read lands before expiry on a loaded host.
    cache
        .set(b"k1", b"v1", Duration::from_millis(500))
        .expect("set");

    let v = cache.get(b"k1").expect("get");
    assert_eq!(v.as_deref(), Some(&b"v1"[..]));

    may::coroutine::sleep(Duration::from_millis(600));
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
    let cache = BucketTtlCache::new(pool.clone(), unique_name("test_delete"));

    cache
        .set(b"delkey", b"val", Duration::from_secs(5))
        .expect("set");
    assert!(cache.get(b"delkey").expect("get").is_some());

    cache.delete(b"delkey").expect("delete");
    assert!(cache.get(b"delkey").expect("get after delete").is_none());
}

// With glommio also enabled, cache futures can hold a glommio timer and are
// not `Send`, so they cannot go through `tokio::spawn`.
#[cfg(all(
    feature = "rt-tokio",
    not(all(feature = "rt-glommio", target_os = "linux"))
))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cache_concurrent_async_ops() {
    const CONCURRENCY: u32 = 32;
    let Some(pool) = start_network_and_pool_sized(CONCURRENCY as u64 + 8) else {
        if cfg!(feature = "db-fdb") {
            panic!("live FoundationDB test requested, but no usable cluster was found");
        }
        return;
    };
    let cache = BucketTtlCache::new(pool, unique_name("test_concurrent"));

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
    let cache = BucketTtlCache::new(pool, unique_name("test_cancel"));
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

#[cfg(all(feature = "rt-glommio", target_os = "linux"))]
#[test]
fn cache_async_roundtrip_glommio() {
    let Some(pool) = start_network_and_pool() else {
        if cfg!(feature = "db-fdb") {
            panic!("live FoundationDB test requested, but no usable cluster was found");
        }
        return;
    };
    glommio::LocalExecutor::default().run(async move {
        let cache = BucketTtlCache::new(pool, unique_name("test_glommio"));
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

#[cfg(all(feature = "rt-glommio", target_os = "linux"))]
#[test]
fn cache_gc_glommio() {
    let Some(pool) = start_network_and_pool() else {
        if cfg!(feature = "db-fdb") {
            panic!("live FoundationDB test requested, but no usable cluster was found");
        }
        return;
    };
    glommio::LocalExecutor::default().run(async move {
        let mut cache = BucketTtlCache::new(pool, unique_name("test_glommio_gc"));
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

// Only the tokio and may variants of the GC tests run.
#[cfg(any(feature = "rt-tokio", feature = "rt-may"))]
fn seed_old_gc_record(pool: &FDBPool, ns: &[u8]) -> Vec<u8> {
    use crate::database::fdb::trans::FDBTransaction;
    let loan = pool.try_loan().unwrap();
    let trx = FDBTransaction::new(&loan).unwrap();
    // Well before the first GC run, with no checkpoint and no lazy get cleanup.
    let expiry = now_ms() - 600_000;
    let bucket = bucket_of(expiry, 1000).unwrap();
    let data = k_data_for(ns, b"old");
    let mut value = expiry.to_be_bytes().to_vec();
    value.extend_from_slice(b"expired");
    trx.clear(&k_gc_checkpoint_for(ns)).unwrap();
    trx.set(&data, &value)
        .unwrap()
        .set(&k_ttl_for(ns, bucket, b"old"), b"")
        .unwrap()
        .commit_blocking()
        .unwrap();
    data
}

// Only the tokio and may variants of the GC tests run.
#[cfg(any(feature = "rt-tokio", feature = "rt-may"))]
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
    let ns = unique_name("initial-gc-async");
    let data = seed_old_gc_record(&pool, ns.as_bytes());
    let mut cache = BucketTtlCache::new(pool.clone(), &ns);
    cache.bucket_ms = 1000;
    assert!(cache.gc_once().await.unwrap());
    assert_gc_deleted_data(&pool, &data);
}

#[cfg(feature = "rt-may")]
#[test]
fn initial_gc_collects_oldest_stored_bucket() {
    let pool = start_network_and_pool().expect("test database");
    let ns = unique_name("initial-gc-blocking");
    let data = seed_old_gc_record(&pool, ns.as_bytes());
    let mut cache = BucketTtlCache::new(pool.clone(), &ns);
    cache.bucket_ms = 1000;
    assert!(cache.gc_once().unwrap());
    assert_gc_deleted_data(&pool, &data);
}

// Only the tokio and may variants of the GC tests run.
#[cfg(any(feature = "rt-tokio", feature = "rt-may"))]
/// Seed an expired record, then a checkpoint far behind its bucket.
fn seed_gc_record_behind_old_checkpoint(pool: &FDBPool, ns: &[u8]) -> Vec<u8> {
    use crate::database::fdb::trans::FDBTransaction;
    let data = seed_old_gc_record(pool, ns);
    let loan = pool.try_loan().unwrap();
    let trx = FDBTransaction::new(&loan).unwrap();
    trx.set(&k_gc_checkpoint_for(ns), &1000u64.to_be_bytes())
        .unwrap()
        .commit_blocking()
        .unwrap();
    data
}

#[cfg(feature = "rt-tokio")]
#[tokio::test]
async fn gc_skips_empty_buckets_after_the_checkpoint() {
    let pool = start_network_and_pool().expect("test database");
    let ns = unique_name("gc-skip-async");
    let data = seed_gc_record_behind_old_checkpoint(&pool, ns.as_bytes());
    let mut cache = BucketTtlCache::new(pool.clone(), &ns);
    cache.bucket_ms = 1000;
    assert!(cache.gc_once().await.unwrap());
    assert_gc_deleted_data(&pool, &data);
}

#[cfg(feature = "rt-may")]
#[test]
fn gc_skips_empty_buckets_after_the_checkpoint() {
    let pool = start_network_and_pool().expect("test database");
    let ns = unique_name("gc-skip-blocking");
    let data = seed_gc_record_behind_old_checkpoint(&pool, ns.as_bytes());
    let mut cache = BucketTtlCache::new(pool.clone(), &ns);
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
    let bucket = bucket_of(expiry, 1000).unwrap();
    let mut value = expiry.to_be_bytes().to_vec();
    value.extend_from_slice(b"expired");
    trx.clear(&k_gc_checkpoint_for(ns)).unwrap();
    let mut data_keys = Vec::with_capacity(count);
    for i in 0..count {
        let key = format!("row-{i}");
        let data = k_data_for(ns, key.as_bytes());
        trx.set(&data, &value)
            .unwrap()
            .set(&k_ttl_for(ns, bucket, key.as_bytes()), b"")
            .unwrap();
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

/// The checkpoint stored for `ns`, if any.
fn read_checkpoint(pool: &FDBPool, ns: &[u8]) -> Option<u64> {
    use crate::database::fdb::trans::FDBTransaction;
    let loan = pool.try_loan().unwrap();
    let trx = FDBTransaction::new(&loan).unwrap();
    trx.get_blocking_value_optional(&k_gc_checkpoint_for(ns), true)
        .unwrap()
        .map(|b| u64::from_be_bytes(b.try_into().unwrap()))
}

#[cfg(feature = "rt-tokio")]
#[tokio::test]
async fn gc_collects_a_bucket_over_several_batches() {
    let pool = start_network_and_pool().expect("test database");
    let ns = unique_name("gc-batches-async");
    let (bucket, data_keys) = seed_expired_bucket(&pool, ns.as_bytes(), 1_250);
    let mut cache = BucketTtlCache::new(pool.clone(), ns.as_bytes());
    cache.bucket_ms = 1000;
    cache.gc_batch = 500;
    assert!(cache.gc_once().await.unwrap());
    assert_bucket_collected(&pool, ns.as_bytes(), bucket, &data_keys);
    assert_eq!(read_checkpoint(&pool, ns.as_bytes()), Some(bucket));
}

#[cfg(feature = "rt-may")]
#[test]
fn gc_collects_a_bucket_over_several_batches() {
    let pool = start_network_and_pool().expect("test database");
    let ns = unique_name("gc-batches-blocking");
    let (bucket, data_keys) = seed_expired_bucket(&pool, ns.as_bytes(), 1_250);
    let mut cache = BucketTtlCache::new(pool.clone(), ns.as_bytes());
    cache.bucket_ms = 1000;
    cache.gc_batch = 500;
    assert!(cache.gc_once().unwrap());
    assert_bucket_collected(&pool, ns.as_bytes(), bucket, &data_keys);
    assert_eq!(read_checkpoint(&pool, ns.as_bytes()), Some(bucket));
}

/// GC reads data rows with snapshot reads. A row refreshed by `set` after that
/// read must make the GC commit conflict instead of being deleted.
#[test]
fn gc_batch_conflicts_with_a_concurrent_refresh() {
    use crate::database::fdb::trans::{FDBRange, FDBTransaction, fdb_error_code};
    let pool = start_network_and_pool().expect("test database");
    let ns = unique_name("gc-conflict");
    let (bucket, data_keys) = seed_expired_bucket(&pool, ns.as_bytes(), 1);
    let (start, end) = pfx_bucket_for(ns.as_bytes(), bucket).unwrap();
    let gc_loan = pool.try_loan().unwrap();
    let writer_loan = pool.try_loan().unwrap();

    let gc = FDBTransaction::new(&gc_loan).unwrap();
    let (rows, _) = gc
        .get_range_blocking(&FDBRange::exact_prefix(&start, &end, 10).snapshot(true))
        .unwrap();
    let targets = gc_targets(ns.as_bytes(), bucket, &rows);
    let values = gc.get_many_blocking(&targets, true).unwrap();

    // A concurrent `set` refreshes the row after GC read it as expired.
    let mut fresh = (now_ms() + 600_000).to_be_bytes().to_vec();
    fresh.extend_from_slice(b"fresh");
    let writer = FDBTransaction::new(&writer_loan).unwrap();
    writer
        .set(&data_keys[0], &fresh)
        .unwrap()
        .commit_blocking()
        .unwrap();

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

/// A writer whose clock lags behind the GC node computes an expiry in a bucket
/// GC already finished. Its TTL row must land after the checkpoint instead,
/// where GC will still find it.
#[test]
fn set_never_writes_a_ttl_row_behind_the_gc_checkpoint() {
    use crate::database::fdb::trans::{FDBOwnedRange, FDBTransaction};
    let pool = start_network_and_pool().expect("test database");
    let ns = unique_name("ttl-clamp");
    let mut cache = BucketTtlCache::new(pool.clone(), &ns);
    cache.bucket_ms = 1000;
    // GC already finished a bucket ten buckets past this writer's "now".
    let checkpoint = bucket_of(now_ms(), 1000).unwrap() + 10_000;
    let loan = pool.try_loan().unwrap();
    let trx = FDBTransaction::new(&loan).unwrap();
    trx.set(
        &k_gc_checkpoint_for(ns.as_bytes()),
        &checkpoint.to_be_bytes(),
    )
    .unwrap()
    .commit_blocking()
    .unwrap();

    let (payload, exp_ms) = cache.payload(b"v", Duration::from_millis(1)).unwrap();
    let trx = FDBTransaction::new(&loan).unwrap();
    cache
        .stage_set_blocking(&trx, b"late", &payload, exp_ms)
        .unwrap();
    trx.commit_blocking().unwrap();

    let trx = FDBTransaction::new(&loan).unwrap();
    let all_ttl = FDBOwnedRange::prefix(&ns_key(ns.as_bytes(), TTL_SEG, 0), 10).unwrap();
    let (rows, _) = trx.get_owned_range_blocking(&all_ttl).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(
        oldest_bucket(ns.as_bytes(), &rows).unwrap(),
        Some(checkpoint + 1000)
    );
    assert_eq!(
        rows[0].0,
        k_ttl_for(ns.as_bytes(), checkpoint + 1000, b"late")
    );
}

/// A `set` that read the old checkpoint must not commit after GC moved it:
/// its TTL row could land in the bucket GC just finished.
#[test]
fn set_conflicts_with_a_concurrent_checkpoint_move() {
    use crate::database::fdb::trans::{FDBTransaction, fdb_error_code};
    let pool = start_network_and_pool().expect("test database");
    let ns = unique_name("set-vs-gc");
    let mut cache = BucketTtlCache::new(pool.clone(), &ns);
    cache.bucket_ms = 1000;
    let writer_loan = pool.try_loan().unwrap();
    let gc_loan = pool.try_loan().unwrap();

    let (payload, exp_ms) = cache.payload(b"v", Duration::from_millis(1)).unwrap();
    let writer = FDBTransaction::new(&writer_loan).unwrap();
    cache
        .stage_set_blocking(&writer, b"k", &payload, exp_ms)
        .unwrap();

    // GC finishes the writer's bucket and moves the checkpoint onto it.
    let gc = FDBTransaction::new(&gc_loan).unwrap();
    gc.set(
        &k_gc_checkpoint_for(ns.as_bytes()),
        &bucket_of(exp_ms, 1000).unwrap().to_be_bytes(),
    )
    .unwrap()
    .commit_blocking()
    .unwrap();

    let error = writer
        .commit_blocking()
        .expect_err("set must not write behind a moved checkpoint");
    assert_eq!(fdb_error_code(&error), Some(1020), "{error}");
}

/// GC's last batch moves the checkpoint. If a lagging writer adds a TTL row to
/// that bucket meanwhile, the GC commit must conflict rather than leave the row
/// behind the checkpoint, and the retry must collect it.
#[test]
fn gc_checkpoint_move_conflicts_with_a_late_ttl_row() {
    use crate::database::fdb::trans::{FDBTransaction, fdb_error_code};
    let pool = start_network_and_pool().expect("test database");
    let ns = unique_name("gc-vs-late-row");
    let (bucket, mut data_keys) = seed_expired_bucket(&pool, ns.as_bytes(), 1);
    let mut cache = BucketTtlCache::new(pool.clone(), &ns);
    cache.bucket_ms = 1000;
    let gc_loan = pool.try_loan().unwrap();
    let writer_loan = pool.try_loan().unwrap();
    let now = now_ms();
    let limit = cache.gc_limit_bucket(now).unwrap();

    let gc = FDBTransaction::new(&gc_loan).unwrap();
    assert_eq!(
        cache.gc_step_blocking(&gc, limit, now).unwrap(),
        GcStep::Finished
    );

    // A writer that read the checkpoint before GC adds an expired row there.
    let late = k_data_for(ns.as_bytes(), b"late");
    let mut value = (now - 600_000).to_be_bytes().to_vec();
    value.extend_from_slice(b"late");
    let writer = FDBTransaction::new(&writer_loan).unwrap();
    writer
        .set(&late, &value)
        .unwrap()
        .set(&k_ttl_for(ns.as_bytes(), bucket, b"late"), b"")
        .unwrap()
        .commit_blocking()
        .unwrap();

    let error = gc
        .commit_blocking()
        .expect_err("GC must not move the checkpoint past a new TTL row");
    assert_eq!(fdb_error_code(&error), Some(1020), "{error}");
    gc.retry_or_fail_blocking(error).unwrap();

    // The replay sees the late row and collects it with the bucket.
    assert_eq!(
        cache.gc_step_blocking(&gc, limit, now).unwrap(),
        GcStep::Finished
    );
    gc.commit_blocking().unwrap();
    data_keys.push(late);
    assert_bucket_collected(&pool, ns.as_bytes(), bucket, &data_keys);
    assert_eq!(read_checkpoint(&pool, ns.as_bytes()), Some(bucket));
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
    let cache = BucketTtlCache::new(pool.clone(), unique_name("test_busy_pool"));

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
    assert!(error.to_string().contains("all 1 handles"), "{error}");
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
    let cache = BucketTtlCache::new(pool.clone(), unique_name("test_busy_pool_blocking"));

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
    assert!(error.to_string().contains("all 1 handles"), "{error}");
    drop(loan);

    assert_eq!(cache.get(b"busy").unwrap().as_deref(), Some(&b"v"[..]));
    cache.delete(b"busy").unwrap();
}
