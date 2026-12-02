// Stopping the FDB network wakes waits already in progress. FDB runs one
// network per process and cannot restart it, so this stop test lives in its
// own test binary (its own process), apart from the unit tests that share a
// network that is never stopped (tests/unit/database/fdb/shared.rs).
#![cfg(feature = "db-fdb")]
// Tests may unwrap, expect and assert (see [lints.clippy] in Cargo.toml).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_macros)]

use sib::database::fdb::{
    db::{FDB, FDBOptions},
    future::FDBFuture,
    network::is_network_stopped,
    trans::FDBTransaction,
};
use std::{
    sync::{Arc, mpsc},
    time::{Duration, Instant},
};

fn cluster_file() -> String {
    std::env::var("SIB_FDB_CLUSTER_FILE").unwrap_or_else(|_| {
        if cfg!(target_os = "macos") {
            "/usr/local/etc/foundationdb/fdb.cluster".into()
        } else {
            "/etc/foundationdb/fdb.cluster".into()
        }
    })
}

/// A watch on a fresh key, committed so it is armed. Nobody writes the key,
/// so the watch stays pending until the network stops.
fn armed_watch(db: &FDB) -> FDBFuture {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let key = format!("sib-tests/network-stop-{}-{nanos}", std::process::id());
    let trx = FDBTransaction::new(db).unwrap();
    let watch = trx.watch(key.as_bytes()).unwrap();
    trx.commit_blocking().unwrap();
    assert!(!watch.is_ready(), "nobody wrote the watched key");
    watch
}

#[test]
fn stopping_the_network_wakes_waits_in_progress() {
    let guard = sib::fdb_network_start!().expect("FDB network");
    // No transaction timeout, so only the stop can end the watches.
    let db = FDB::with_options(
        &cluster_file(),
        &FDBOptions {
            transaction_timeout: None,
            transaction_retry_limit: None,
        },
    )
    .expect("database");

    // Each waiter reports whether its watch was ready when its wait returned.
    let (done_tx, done_rx) = mpsc::channel::<(&'static str, bool)>();
    let mut waiters = 0;

    // A thread blocked in `wait`, as the blocking transaction helpers are.
    let watch = Arc::new(armed_watch(&db));
    {
        let (watch, done_tx) = (Arc::clone(&watch), done_tx.clone());
        std::thread::spawn(move || {
            watch.wait();
            let _ = done_tx.send(("thread wait", watch.is_ready()));
        });
        waiters += 1;
    }

    // An async task awaiting `ready`, on a different watch.
    #[cfg(feature = "rt-tokio")]
    let async_watch = {
        let watch = Arc::new(armed_watch(&db));
        let (task_watch, done_tx) = (Arc::clone(&watch), done_tx.clone());
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .build()
                .unwrap();
            rt.block_on(task_watch.ready());
            let _ = done_tx.send(("async ready", task_watch.is_ready()));
        });
        waiters += 1;
        watch
    };

    // A `may` coroutine parked in `wait`, and a second waiter on its watch.
    #[cfg(feature = "rt-may")]
    let may_watch = {
        let watch = Arc::new(armed_watch(&db));
        for name in ["coroutine wait", "second coroutine wait"] {
            let (watch, done_tx) = (Arc::clone(&watch), done_tx.clone());
            may::go!(move || {
                watch.wait();
                let _ = done_tx.send((name, watch.is_ready()));
            });
            waiters += 1;
        }
        watch
    };

    // Let every waiter park on its watch.
    std::thread::sleep(Duration::from_millis(300));
    assert!(
        done_rx.try_recv().is_err(),
        "a wait returned before the network stopped"
    );

    let stopped_at = Instant::now();
    sib::fdb_network_stop!(guard).expect("network stopped");
    assert!(is_network_stopped());
    for _ in 0..waiters {
        let (name, ready) = done_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("every wait returned after the stop");
        assert!(!ready, "{name}: the watch cannot have fired");
    }
    assert!(
        stopped_at.elapsed() < Duration::from_secs(5),
        "waits took {:?} to return",
        stopped_at.elapsed()
    );

    // Waiting again returns at once, and new work fails fast.
    watch.wait();
    assert!(!watch.is_ready());
    #[cfg(feature = "rt-tokio")]
    {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        rt.block_on(async_watch.ready());
        assert!(!async_watch.is_ready());
    }
    #[cfg(feature = "rt-may")]
    {
        may_watch.wait();
        assert!(!may_watch.is_ready());
    }
    let error = FDBTransaction::new(&db).err().expect("refused after stop");
    assert_eq!(error.kind(), std::io::ErrorKind::NotConnected);
}
