use std::time::Duration;

/// Defaults applied to every transaction created from an [`FDB`] handle.
///
/// They bound how long a transaction, retries included, can wait on an
/// unavailable cluster. A transaction may still override them with its own
/// `Timeout` and `RetryLimit` options (for example a long-lived watch).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FDBOptions {
    /// Cancel a transaction this long after it starts, counting every retry.
    /// `None` disables the timeout.
    pub transaction_timeout: Option<Duration>,
    /// How many times `on_error` may retry a transaction before it returns the
    /// last error. `None` allows unlimited retries.
    pub transaction_retry_limit: Option<u32>,
}

impl Default for FDBOptions {
    fn default() -> Self {
        Self {
            transaction_timeout: Some(Duration::from_secs(5)),
            transaction_retry_limit: Some(10),
        }
    }
}

#[derive(Debug)]
pub struct FDB {
    pub(crate) db: *mut foundationdb_sys::FDBDatabase,
}

// SAFETY: FoundationDB's FDBDatabase handle is thread-safe to use across threads.
unsafe impl Send for FDB {}
unsafe impl Sync for FDB {}

impl FDB {
    /// Open a database handle with the default [`FDBOptions`].
    pub fn new(cluster_file_path: &str) -> std::io::Result<Self> {
        Self::with_options(cluster_file_path, &FDBOptions::default())
    }

    /// Open a database handle whose transactions use `options`.
    pub fn with_options(cluster_file_path: &str, options: &FDBOptions) -> std::io::Result<Self> {
        crate::database::fdb::network::ensure_network_running()?;
        let mut db: *mut foundationdb_sys::FDBDatabase = std::ptr::null_mut();
        let c_path = std::ffi::CString::new(cluster_file_path)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
        let res = unsafe { foundationdb_sys::fdb_create_database(c_path.as_ptr(), &mut db) };
        if res != 0 {
            return Err(crate::database::fdb::trans::fdb_err_context(
                res,
                &format!("failed to create FoundationDB database from {cluster_file_path:?}"),
            ));
        }
        // Owned from here on, so an option error destroys the handle.
        let fdb = Self { db };
        fdb.set_transaction_timeout(options.transaction_timeout)?;
        fdb.set_transaction_retry_limit(options.transaction_retry_limit)?;
        Ok(fdb)
    }

    /// Set the timeout of transactions created after this call; `None` disables it.
    pub fn set_transaction_timeout(&self, timeout: Option<Duration>) -> std::io::Result<()> {
        // FDB accepts [0, i32::MAX] milliseconds, and 0 disables the timeout.
        let ms = timeout.map_or(0, |t| {
            i64::try_from(t.as_millis())
                .unwrap_or(i64::MAX)
                .clamp(1, i64::from(i32::MAX))
        });
        self.set_int_option(
            foundationdb_sys::FDBDatabaseOption_FDB_DB_OPTION_TRANSACTION_TIMEOUT,
            ms,
        )
    }

    /// Set the retry limit of transactions created after this call; `None` is unlimited.
    pub fn set_transaction_retry_limit(&self, limit: Option<u32>) -> std::io::Result<()> {
        // FDB accepts [-1, i32::MAX], and -1 disables the limit.
        let limit = limit.map_or(-1, |n| i64::from(n).min(i64::from(i32::MAX)));
        self.set_int_option(
            foundationdb_sys::FDBDatabaseOption_FDB_DB_OPTION_TRANSACTION_RETRY_LIMIT,
            limit,
        )
    }

    fn set_int_option(
        &self,
        option: foundationdb_sys::FDBDatabaseOption,
        value: i64,
    ) -> std::io::Result<()> {
        let bytes = value.to_le_bytes();
        let rc = unsafe {
            foundationdb_sys::fdb_database_set_option(
                self.db,
                option,
                bytes.as_ptr(),
                8, // size_of::<i64>()
            )
        };
        if rc != 0 {
            return Err(crate::database::fdb::trans::fdb_err(rc));
        }
        Ok(())
    }
}

impl Drop for FDB {
    fn drop(&mut self) {
        if self.db.is_null() {
            return;
        }
        unsafe { foundationdb_sys::fdb_database_destroy(self.db) };
        self.db = std::ptr::null_mut();
    }
}
