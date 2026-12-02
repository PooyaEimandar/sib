use super::*;

fn live_db() -> FDB {
    crate::database::fdb::test_shared::fdb_test_network_start().expect("FDB network");
    let cluster = std::env::var("SIB_FDB_CLUSTER_FILE").unwrap_or_else(|_| {
        if cfg!(target_os = "macos") {
            "/usr/local/etc/foundationdb/fdb.cluster".into()
        } else {
            "/etc/foundationdb/fdb.cluster".into()
        }
    });
    FDB::new(&cluster).expect("test database")
}

#[test]
fn run_replays_writes_after_a_read_error() {
    let db = live_db();
    let key = b"sib-tests/retry-whole-transaction";
    let mut attempts = 0;
    run(&db, |trx| {
        attempts += 1;
        trx.set_option(FDBTransactionOption::Timeout, &5000_i64.to_le_bytes())?;
        if attempts == 1 {
            // An old read version deterministically triggers transaction_too_old.
            unsafe { foundationdb_sys::fdb_transaction_set_read_version(trx.trs, 1) };
        }
        trx.set(key, b"preserved")?;
        trx.get_blocking_value_optional(b"sib-tests/unrelated-read", false)?;
        Ok(FDBTransactionOutcome::Ok(()))
    })
    .expect("replay entire transaction");
    assert!(attempts >= 2);
    let trx = FDBTransaction::new(&db).unwrap();
    assert_eq!(
        trx.get_blocking_value_optional(key, false)
            .unwrap()
            .as_deref(),
        Some(&b"preserved"[..])
    );
    trx.clear(key).unwrap().commit_blocking().unwrap();
}

#[cfg(feature = "rt-tokio")]
#[tokio::test]
async fn async_read_failure_does_not_silently_reset_transaction() {
    let db = live_db();
    let trx = FDBTransaction::new(&db).unwrap();
    trx.set_option(FDBTransactionOption::Timeout, &5000_i64.to_le_bytes())
        .unwrap();
    unsafe { foundationdb_sys::fdb_transaction_set_read_version(trx.trs, 1) };
    trx.set(b"sib-tests/failed-read-write", b"must-not-partially-commit")
        .unwrap();
    let error = trx
        .get_async_value_optional(b"sib-tests/unrelated-read", false)
        .await
        .unwrap_err();
    assert!(
        error
            .get_ref()
            .unwrap()
            .downcast_ref::<FDBError>()
            .is_some()
    );
    assert!(trx.commit_async().await.is_err());
}

#[test]
fn prefix_end_builds_lexicographic_successor() {
    assert_eq!(prefix_end(b"abc").as_deref(), Some(&b"abd"[..]));
    assert_eq!(prefix_end(&[b'a', 0xFF]).as_deref(), Some(&b"b"[..]));
    assert!(prefix_end(&[0xFF]).is_none());
}

#[test]
fn owned_prefix_range_covers_keys_with_ff_suffix() {
    let range = FDBOwnedRange::prefix(&[b'a', 0xFF], 100).expect("finite prefix");
    let inside = [b'a', 0xFF, 0xFF];

    assert!(inside.as_slice() >= range.begin_key.as_slice());
    assert!(inside.as_slice() < range.end_key.as_slice());
    assert_eq!(range.limit, 100);
    // Range reads add conflicts unless the caller opts in to a snapshot.
    assert!(!range.snapshot);
}

#[test]
fn owned_range_can_advance_to_next_page() {
    let range = FDBOwnedRange::between(b"a".to_vec(), b"z".to_vec(), 50).after_key(b"mid");
    let borrowed = range.as_range();

    assert_eq!(borrowed.begin_key, b"mid");
    // after_key => FIRST_GREATER_THAN(mid) = (or_equal=true, offset=1), so the
    // next page starts strictly after "mid" rather than re-reading it.
    assert!(borrowed.begin_or_equal);
    assert_eq!(borrowed.begin_offset, 1);
    assert_eq!(borrowed.end_key, b"z");
    // end selector is FIRST_GREATER_OR_EQUAL(end) = (or_equal=false, offset=1).
    assert!(!borrowed.end_or_equal);
    assert_eq!(borrowed.end_offset, 1);
    assert_eq!(borrowed.limit, 50);
    assert_eq!(borrowed.iteration, 1);
}

#[test]
fn owned_range_builder_preserves_tuning_options() {
    let range = FDBOwnedRange::between(b"a".to_vec(), b"z".to_vec(), 10)
        .with_limit(20)
        .with_target_bytes(4096)
        .with_streaming_mode(FDBStreamingMode::Iterator)
        .snapshot(false);
    let borrowed = range.as_range();

    assert_eq!(borrowed.limit, 20);
    assert_eq!(borrowed.target_bytes, 4096);
    assert_eq!(borrowed.mode, FDBStreamingMode::Iterator);
    assert!(!borrowed.snapshot);
}

fn cluster_file() -> String {
    std::env::var("SIB_FDB_CLUSTER_FILE").unwrap_or_else(|_| {
        if cfg!(target_os = "macos") {
            "/usr/local/etc/foundationdb/fdb.cluster".into()
        } else {
            "/etc/foundationdb/fdb.cluster".into()
        }
    })
}

fn live_db_with(options: crate::database::fdb::db::FDBOptions) -> FDB {
    crate::database::fdb::test_shared::fdb_test_network_start().expect("FDB network");
    FDB::with_options(&cluster_file(), &options).expect("test database")
}

#[test]
fn database_timeout_cancels_its_transactions() {
    let db = live_db_with(crate::database::fdb::db::FDBOptions {
        transaction_timeout: Some(std::time::Duration::from_millis(10)),
        transaction_retry_limit: None,
    });
    let trx = FDBTransaction::new(&db).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(50));
    let error = trx
        .get_blocking_value_optional(b"sib-tests/timeout", false)
        .unwrap_err();
    // transaction_timed_out, which on_error does not retry.
    assert_eq!(fdb_error_code(&error), Some(1031), "{error}");
    assert!(trx.retry_or_fail_blocking(error).is_err());
}

#[test]
fn database_retry_limit_bounds_run() {
    let db = live_db_with(crate::database::fdb::db::FDBOptions {
        transaction_timeout: None,
        transaction_retry_limit: Some(2),
    });
    let mut attempts = 0;
    let result = run(&db, |_trx| {
        attempts += 1;
        Ok(FDBTransactionOutcome::<()>::Retry(1020))
    });
    let error = result.expect_err("retry limit reached");
    assert_eq!(fdb_error_code(&error), Some(1020), "{error}");
    assert_eq!(attempts, 3, "one attempt plus two retries");
}

#[test]
fn retry_or_fail_returns_other_errors_unchanged() {
    let db = live_db();
    let trx = FDBTransaction::new(&db).unwrap();
    let error = trx
        .retry_or_fail_blocking(std::io::Error::other("not from FDB"))
        .unwrap_err();
    assert_eq!(error.to_string(), "not from FDB");
}

#[test]
fn get_many_returns_values_in_key_order() {
    let db = live_db();
    let a = b"sib-tests/get-many/a";
    let b = b"sib-tests/get-many/b";
    let c = b"sib-tests/get-many/c";
    let trx = FDBTransaction::new(&db).unwrap();
    trx.set(a, b"1")
        .unwrap()
        .clear(b)
        .unwrap()
        .set(c, b"3")
        .unwrap();
    trx.commit_blocking().unwrap();

    let trx = FDBTransaction::new(&db).unwrap();
    let values = trx
        .get_many_blocking(&[&a[..], &b[..], &c[..]], true)
        .unwrap();
    assert_eq!(values, vec![Some(b"1".to_vec()), None, Some(b"3".to_vec())]);
    trx.clear(a)
        .unwrap()
        .clear(c)
        .unwrap()
        .commit_blocking()
        .unwrap();
}

#[cfg(feature = "rt-tokio")]
#[tokio::test]
async fn get_many_async_returns_values_in_key_order() {
    let db = live_db();
    let a = b"sib-tests/get-many-async/a";
    let b = b"sib-tests/get-many-async/b";
    let trx = FDBTransaction::new(&db).unwrap();
    trx.set(a, b"1").unwrap().clear(b).unwrap();
    trx.commit_async().await.unwrap();

    let trx = FDBTransaction::new(&db).unwrap();
    let values = trx.get_many_async(&[&a[..], &b[..]], true).await.unwrap();
    assert_eq!(values, vec![Some(b"1".to_vec()), None]);
    trx.clear(a).unwrap();
    trx.commit_async().await.unwrap();
}

/// With one `may` worker, a coroutine waiting on FDB must leave the worker free:
/// the watch below fires only when a second coroutine on that worker writes.
#[cfg(feature = "rt-may")]
#[test]
fn may_wait_parks_only_the_coroutine() {
    crate::init_global_poller(1, 1024 * 1024);
    let db = std::sync::Arc::new(live_db());
    let key = format!(
        "sib-tests/may-wait/{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let (tx, rx) = std::sync::mpsc::channel();

    let watcher = {
        let db = std::sync::Arc::clone(&db);
        let key = key.clone();
        unsafe {
            may::coroutine::spawn(move || {
                let trx = FDBTransaction::new(&db).unwrap();
                let watch = trx.watch(key.as_bytes()).unwrap();
                trx.commit_blocking().unwrap();
                watch.wait();
                tx.send(watch.get_error_code()).unwrap();
            })
        }
    };
    let writer = {
        let db = std::sync::Arc::clone(&db);
        let key = key.clone();
        unsafe {
            may::coroutine::spawn(move || {
                may::coroutine::sleep(std::time::Duration::from_millis(100));
                let trx = FDBTransaction::new(&db).unwrap();
                trx.set(key.as_bytes(), b"changed").unwrap();
                trx.commit_blocking().unwrap();
            })
        }
    };

    let code = rx
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("watch fired");
    assert_eq!(code, 0, "watch failed instead of seeing the write");
    watcher.join().unwrap();
    writer.join().unwrap();
    let trx = FDBTransaction::new(&db).unwrap();
    trx.clear(key.as_bytes())
        .unwrap()
        .commit_blocking()
        .unwrap();
}

/// Range reads are not snapshots by default: a range changed by another
/// transaction after it was read makes the reader's commit conflict, so `run`
/// replays it instead of losing the update.
#[test]
fn range_reads_add_conflicts_by_default() {
    let db = live_db();
    let prefix = crate::database::fdb::test_shared::unique_name("sib-tests/range-conflict");
    let a = format!("{prefix}/a");
    let b = format!("{prefix}/b");
    let total = format!("{prefix}-total");
    let seed = FDBTransaction::new(&db).unwrap();
    seed.set(a.as_bytes(), b"1")
        .unwrap()
        .commit_blocking()
        .unwrap();

    let reader = FDBTransaction::new(&db).unwrap();
    let range = FDBOwnedRange::prefix(prefix.as_bytes(), 10).unwrap();
    let (rows, _) = reader.get_owned_range_blocking(&range).unwrap();
    assert_eq!(rows.len(), 1);

    let writer = FDBTransaction::new(&db).unwrap();
    writer
        .set(b.as_bytes(), b"1")
        .unwrap()
        .commit_blocking()
        .unwrap();

    reader.set(total.as_bytes(), b"1").unwrap();
    let error = reader
        .commit_blocking()
        .expect_err("a stale range read must not commit");
    assert_eq!(fdb_error_code(&error), Some(1020), "{error}");

    // Opting in to a snapshot read keeps the old, conflict-free behavior.
    let reader = FDBTransaction::new(&db).unwrap();
    reader
        .get_owned_range_blocking(&range.clone().snapshot(true))
        .unwrap();
    let writer = FDBTransaction::new(&db).unwrap();
    writer
        .clear(a.as_bytes())
        .unwrap()
        .commit_blocking()
        .unwrap();
    reader.set(total.as_bytes(), b"2").unwrap();
    reader.commit_blocking().unwrap();

    let cleanup = FDBTransaction::new(&db).unwrap();
    cleanup
        .clear_range(prefix.as_bytes(), &prefix_end(prefix.as_bytes()).unwrap())
        .unwrap()
        .clear(total.as_bytes())
        .unwrap()
        .commit_blocking()
        .unwrap();
}

#[test]
fn database_creation_errors_name_the_cluster_file() {
    crate::database::fdb::test_shared::fdb_test_network_start().expect("FDB network");
    let path = "/nonexistent/sib-tests/fdb.cluster";
    match FDB::new(path) {
        // Some client versions defer cluster file errors to the first read.
        Ok(_) => {}
        Err(error) => {
            assert!(fdb_error_code(&error).is_some(), "{error}");
            assert!(error.to_string().contains(path), "{error}");
        }
    }
}
