pub fn fdb_test_network_start() -> Result<(), String> {
    static NETWORK: std::sync::OnceLock<Result<(), String>> = std::sync::OnceLock::new();
    NETWORK
        .get_or_init(|| {
            let network = std::sync::Arc::new(
                crate::database::fdb::network::FDBNetwork::new(None)
                    .map_err(|err| err.to_string())?,
            );
            let runner = std::sync::Arc::clone(&network);
            // Keep the singleton alive for the whole process; never stop it.
            std::mem::forget(network);
            std::thread::spawn(move || {
                let _ = runner.run();
            });
            std::thread::sleep(std::time::Duration::from_millis(500));
            Ok(())
        })
        .clone()
}

/// A key or namespace no other test, run or process shares.
pub fn unique_name(base: &str) -> String {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    format!("{base}-{}-{nanos}-{n}", std::process::id())
}

/// A database handle on the live test cluster (`SIB_FDB_CLUSTER_FILE`).
#[cfg(feature = "rt-tokio")]
pub fn live_db() -> crate::database::fdb::db::FDB {
    fdb_test_network_start().expect("FDB network");
    let cluster = std::env::var("SIB_FDB_CLUSTER_FILE").unwrap_or_else(|_| {
        if cfg!(target_os = "macos") {
            "/usr/local/etc/foundationdb/fdb.cluster".into()
        } else {
            "/etc/foundationdb/fdb.cluster".into()
        }
    });
    crate::database::fdb::db::FDB::new(&cluster).expect("test database")
}
