#[cfg(feature = "rt-tokio")]
use super::*;
#[cfg(feature = "rt-tokio")]
use crate::database::fdb::test_shared::{live_db, unique_name};
#[cfg(feature = "rt-tokio")]
use crate::database::fdb::trans::FDBTransaction;

/// A watch on a fresh key, committed so it is armed, and the key it watches.
#[cfg(feature = "rt-tokio")]
async fn armed_watch(db: &crate::database::fdb::db::FDB) -> (FDBFuture, String) {
    let key = unique_name("sib-tests/future-watch");
    let trx = FDBTransaction::new(db).unwrap();
    let watch = trx.watch(key.as_bytes()).unwrap();
    trx.commit_async().await.unwrap();
    (watch, key)
}

#[cfg(feature = "rt-tokio")]
async fn write_key(db: &crate::database::fdb::db::FDB, key: &str) {
    let trx = FDBTransaction::new(db).unwrap();
    trx.set(key.as_bytes(), b"changed").unwrap();
    trx.commit_async().await.unwrap();
}

/// Polling `ready()` in a timeout loop (as a `select!` with a sleep arm does)
/// must register one FDB callback per future, not one per `Ready`, and must
/// never report a pending future as ready.
#[cfg(feature = "rt-tokio")]
#[tokio::test]
async fn ready_registers_one_callback_across_many_polls() {
    let db = live_db();
    let (watch, key) = armed_watch(&db).await;

    for _ in 0..64 {
        let polled = tokio::time::timeout(std::time::Duration::from_millis(1), watch.ready()).await;
        assert!(
            polled.is_err(),
            "ready() resolved while the watch is pending"
        );
    }
    assert!(!watch.is_ready());

    let signal = watch
        .signal
        .get()
        .expect("callback registered")
        .as_ref()
        .expect("FDB accepted the callback");
    // One ref in the future, one held by the C callback: a single registration.
    assert_eq!(Arc::strong_count(signal), 2);
    {
        let state = signal.wakers.lock().unwrap();
        assert!(!state.fired);
        // Every dropped `Ready` gave its waker slot back.
        assert!(state.slots.iter().all(Option::is_none));
        assert!(state.slots.len() <= 1, "slots were not reused");
    }

    write_key(&db, &key).await;
    tokio::time::timeout(std::time::Duration::from_secs(10), watch.ready())
        .await
        .expect("watch fired");
    assert_eq!(watch.get_error_code(), 0);
    let trx = FDBTransaction::new(&db).unwrap();
    trx.clear(key.as_bytes()).unwrap();
    trx.commit_async().await.unwrap();
}

/// Several tasks awaiting the same future share its one callback, and all wake.
#[cfg(feature = "rt-tokio")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ready_wakes_every_concurrent_waiter() {
    let db = live_db();
    let (watch, key) = armed_watch(&db).await;
    let watch = Arc::new(watch);

    let waiters: Vec<_> = (0..4)
        .map(|_| {
            let watch = Arc::clone(&watch);
            tokio::spawn(async move { watch.ready().await })
        })
        .collect();
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert!(!watch.is_ready());

    write_key(&db, &key).await;
    for waiter in waiters {
        tokio::time::timeout(std::time::Duration::from_secs(10), waiter)
            .await
            .expect("waiter woke")
            .unwrap();
    }
    assert_eq!(watch.get_error_code(), 0);
    let trx = FDBTransaction::new(&db).unwrap();
    trx.clear(key.as_bytes()).unwrap();
    trx.commit_async().await.unwrap();
}
