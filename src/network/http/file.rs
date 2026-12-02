#[cfg(all(feature = "net-h3-server", target_os = "linux"))]
use crate::network::http::session::H3Streaming;
use crate::network::http::session::Session;
#[cfg(feature = "net-h1-server")]
use crate::network::http::session::{BlockingSession, H1Streaming};
#[cfg(feature = "net-h2-server")]
use crate::network::http::session::{H1StreamingAsync, H2Streaming};
use bytes::Bytes;
use dashmap::DashMap;
use http::{HeaderMap, HeaderValue, StatusCode, header};
use mime::Mime;
use sha2::{Digest, Sha256};
use std::{
    fs::Metadata,
    io::Read,
    ops::Range,
    path::{Component, Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime},
};
use tracing::{debug, error};

macro_rules! get_error_headers {
    ($close:expr) => {{
        let mut headers = HeaderMap::new();
        headers.insert(header::CONTENT_LENGTH, HeaderValue::from_static("0"));
        if $close {
            headers.insert(http::header::CONNECTION, HeaderValue::from_static("close"));
        }
        headers
    }};
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum EncodingType {
    None,
    NotAcceptable,
    Gzip {
        level: u32,
    },
    Br {
        buffer_size: usize,
        quality: u32,
        lgwindow: u32,
    },
    Zstd {
        level: i32,
    },
}

impl EncodingType {
    pub fn as_str(&self) -> &'static str {
        match self {
            EncodingType::Gzip { .. } => "gzip",
            EncodingType::Br { .. } => "br",
            EncodingType::Zstd { .. } => "zstd",
            EncodingType::None => "",
            EncodingType::NotAcceptable => "not-acceptable",
        }
    }
}

// Metadata identifies a file version for the caches. On Unix it includes inode
// identity and change time, so restoring mtime cannot hide a rewrite. Other
// platforms compare size and modification time only.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct FileStamp {
    size: u64,
    modified: SystemTime,
    #[cfg(unix)]
    identity: (u64, u64),
    #[cfg(unix)]
    changed: (i64, i64),
}

impl FileStamp {
    fn from_metadata(meta: &Metadata) -> std::io::Result<Self> {
        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt;
        Ok(Self {
            size: meta.len(),
            modified: meta.modified()?,
            #[cfg(unix)]
            identity: (meta.dev(), meta.ino()),
            #[cfg(unix)]
            changed: (meta.ctime(), meta.ctime_nsec()),
        })
    }
}

fn file_changed(path: &Path) -> std::io::Error {
    std::io::Error::other(format!(
        "{} changed after its ETag was computed",
        path.display()
    ))
}

// Fail unless an opened file is still the version its ETag describes.
fn ensure_unchanged(meta: &Metadata, expected: &FileStamp, path: &Path) -> std::io::Result<()> {
    if FileStamp::from_metadata(meta)? == *expected {
        Ok(())
    } else {
        Err(file_changed(path))
    }
}

#[derive(Clone)]
struct FileVersion {
    // Canonical, so every spelling of a path shares one validator.
    path: Arc<Path>,
    stamp: FileStamp,
    etag: String,
}

impl FileVersion {
    fn same(&self, other: &Self) -> bool {
        self.path == other.path && self.stamp == other.stamp && self.etag == other.etag
    }
}

fn same_version(a: &Option<FileVersion>, b: &Option<FileVersion>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => a.same(b),
        (None, None) => true,
        _ => false,
    }
}

#[derive(Clone)]
pub struct FileInfo {
    original: FileVersion,
    mime_type: String,
    last_modified_str: String,
    gz_info: Option<FileVersion>,
    br_info: Option<FileVersion>,
    zstd_info: Option<FileVersion>,
}

/// Validators and on-the-fly compressed responses of served files.
///
/// Cloning is cheap and shares the cache. Every part is bounded: paths and
/// validators by count, compressed bodies by total bytes. Many paths, or many
/// spellings of one path (case variants, symlinks), cannot grow it without
/// limit, and spellings of one file share its hash.
///
/// An ETag hashes the bytes of the representation it describes. A file larger
/// than [`FileCache::with_max_hashed_file_size`] (8 MiB by default) gets an
/// ETag from its size and modification time instead, so a HEAD or range request
/// never reads a whole large file; publish such files with a new modification
/// time. A hash is reused while the file's size and modification time (and on
/// Unix its inode and change time) stay the same. Elsewhere, such as on
/// Windows, a replacement of the same size that keeps the old modification
/// time therefore keeps the old ETag. Publish assets atomically with a new
/// modification time, and keep them unchanged while they are served.
#[derive(Clone)]
pub struct FileCache {
    inner: Arc<CacheInner>,
}

#[derive(Clone, Copy, Debug)]
struct CacheLimits {
    max_entries: usize,
    max_compressed_bytes: usize,
    max_hashed_file_size: u64,
    max_concurrent_compressions: usize,
    send_idle_timeout: Duration,
}

struct CacheInner {
    limits: CacheLimits,
    // By requested path: a hit costs one stat per representation.
    infos: DashMap<PathBuf, Arc<FileInfo>>,
    // Validators by canonical path, shared by every spelling of the path.
    versions: DashMap<Arc<Path>, (FileStamp, String)>,
    compressed: DashMap<CompressedKey, CompressedEntry>,
    compressed_bytes: AtomicUsize,
    next_seq: AtomicU64,
    compressing: Arc<AtomicUsize>,
    #[cfg(test)]
    hashes: AtomicUsize,
    #[cfg(test)]
    compressions: AtomicUsize,
}

// A compressed response is valid for one version of its source file and one
// set of encoder settings.
#[derive(Clone, PartialEq, Eq, Hash)]
struct CompressedKey {
    path: Arc<Path>,
    stamp: FileStamp,
    encoding: EncodingType,
}

struct CompressedEntry {
    etag: String,
    len: usize,
    // Dropped first under the byte limit; the validator stays useful without it.
    body: Option<Bytes>,
    seq: u64,
}

#[derive(Clone)]
struct Compressed {
    etag: String,
    len: usize,
    body: Option<Bytes>,
}

struct CompressionPermit(Arc<AtomicUsize>);

impl Drop for CompressionPermit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

impl Default for FileCache {
    fn default() -> Self {
        Self::new()
    }
}

impl FileCache {
    pub const DEFAULT_MAX_ENTRIES: usize = 4096;
    pub const DEFAULT_MAX_COMPRESSED_BYTES: usize = 32 * 1024 * 1024;
    pub const DEFAULT_MAX_HASHED_FILE_SIZE: u64 = 8 * 1024 * 1024;
    /// See [`FileCache::with_send_idle_timeout`].
    pub const DEFAULT_SEND_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

    pub fn new() -> Self {
        Self::with_capacity(0)
    }

    /// An empty cache with room for `capacity` paths before it grows.
    pub fn with_capacity(capacity: usize) -> Self {
        Self::from_limits(
            CacheLimits {
                max_entries: Self::DEFAULT_MAX_ENTRIES,
                max_compressed_bytes: Self::DEFAULT_MAX_COMPRESSED_BYTES,
                max_hashed_file_size: Self::DEFAULT_MAX_HASHED_FILE_SIZE,
                max_concurrent_compressions: std::thread::available_parallelism()
                    .map_or(1, |n| n.get()),
                send_idle_timeout: Self::DEFAULT_SEND_IDLE_TIMEOUT,
            },
            capacity,
        )
    }

    fn from_limits(limits: CacheLimits, capacity: usize) -> Self {
        let capacity = capacity.min(limits.max_entries);
        Self {
            inner: Arc::new(CacheInner {
                limits,
                infos: DashMap::with_capacity(capacity),
                versions: DashMap::with_capacity(capacity),
                compressed: DashMap::new(),
                compressed_bytes: AtomicUsize::new(0),
                next_seq: AtomicU64::new(0),
                compressing: Arc::new(AtomicUsize::new(0)),
                #[cfg(test)]
                hashes: AtomicUsize::new(0),
                #[cfg(test)]
                compressions: AtomicUsize::new(0),
            }),
        }
    }

    // The limit methods build a new, empty cache: call them before sharing it.
    fn with_limit(self, set: impl FnOnce(&mut CacheLimits)) -> Self {
        let mut limits = self.inner.limits;
        set(&mut limits);
        Self::from_limits(limits, self.inner.infos.capacity())
    }

    /// Keep at most `max` paths, `max` validators and `max` compressed
    /// responses (default 4096 each).
    pub fn with_max_entries(self, max: usize) -> Self {
        self.with_limit(|limits| limits.max_entries = max.max(1))
    }

    /// Keep at most `max` bytes of compressed responses (default 32 MiB). A
    /// dropped body keeps its ETag and length, so HEAD and revalidation requests
    /// still need no compression.
    pub fn with_max_compressed_bytes(self, max: usize) -> Self {
        self.with_limit(|limits| limits.max_compressed_bytes = max)
    }

    /// Hash files up to `max` bytes for their ETag (default 8 MiB). Larger files
    /// get an ETag from their size and modification time.
    pub fn with_max_hashed_file_size(self, max: u64) -> Self {
        self.with_limit(|limits| limits.max_hashed_file_size = max)
    }

    /// Compress at most `max` files on the fly at once (default: the available
    /// parallelism). Meanwhile other requests get the uncompressed file.
    pub fn with_max_concurrent_compressions(self, max: usize) -> Self {
        self.with_limit(|limits| limits.max_concurrent_compressions = max.max(1))
    }

    /// Reset an HTTP/2 file stream whose peer grants no send window for
    /// `timeout` (default 60 seconds). Each stalled stream holds a file
    /// descriptor, a read buffer and a task until then. A paused media player
    /// stops reading and so stops granting window: raise this if such pauses
    /// should outlive it (the player otherwise resumes with a new request),
    /// and rely on the connection's own idle and keep-alive limits for dead peers.
    pub fn with_send_idle_timeout(self, timeout: Duration) -> Self {
        self.with_limit(|limits| limits.send_idle_timeout = timeout)
    }

    /// The number of cached paths.
    pub fn len(&self) -> usize {
        self.inner.infos.len()
    }

    pub fn is_empty(&self) -> bool {
        self.inner.infos.is_empty()
    }

    pub fn clear(&self) {
        self.inner.infos.clear();
        self.inner.versions.clear();
        self.inner.compressed.clear();
        self.inner.compressed_bytes.store(0, Ordering::Relaxed);
    }
}

#[cfg(test)]
impl FileCache {
    fn hash_count(&self) -> usize {
        self.inner.hashes.load(Ordering::Relaxed)
    }

    fn compression_count(&self) -> usize {
        self.inner.compressions.load(Ordering::Relaxed)
    }
}

/// Create a file cache with the default limits and room for `capacity` paths.
/// See [`FileCache`].
pub fn load_file_cache(capacity: usize) -> FileCache {
    FileCache::with_capacity(capacity)
}

fn insert_bounded<K: Eq + std::hash::Hash, V>(map: &DashMap<K, V>, key: K, value: V, max: usize) {
    if map.len() >= max && !map.contains_key(&key) {
        // Drop about half the entries: amortized constant work per insert,
        // and no shard or path is favoured.
        let mut keep = true;
        map.retain(|_, _| {
            keep = !keep;
            keep
        });
    }
    map.insert(key, value);
}

// The precompressed sidecars of `path`: `gz/<name>.gz`, `br/<name>.br` and
// `zstd/<name>.zstd` next to it.
fn sidecar_paths(path: &Path) -> Option<[PathBuf; 3]> {
    let parent = path.parent()?;
    let name = path.file_name()?.to_str()?;
    Some([
        parent.join("gz").join(format!("{name}.gz")),
        parent.join("br").join(format!("{name}.br")),
        parent.join("zstd").join(format!("{name}.zstd")),
    ])
}

// Whether a stat of a sidecar matches what `CacheInner::sidecar` last found.
#[cfg(feature = "net-h1-server")]
fn sidecar_unchanged(path: &Path, previous: Option<&FileVersion>) -> bool {
    match std::fs::metadata(path) {
        Ok(meta) if meta.is_file() => previous.is_some_and(|previous| {
            FileStamp::from_metadata(&meta).is_ok_and(|stamp| stamp == previous.stamp)
        }),
        Ok(_) => previous.is_none(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => previous.is_none(),
        // Let `lookup` report the error.
        Err(_) => false,
    }
}

enum Lookup {
    Found(Arc<FileInfo>),
    Missing(std::io::Error),
    Invalid(std::io::Error),
}

impl CacheInner {
    fn lookup(&self, path: &Path) -> Lookup {
        let meta = match std::fs::metadata(path) {
            Ok(meta) => meta,
            Err(e) => return Lookup::Missing(e),
        };
        // A directory or device is not a file this server sends: answer 404.
        if !meta.is_file() {
            return Lookup::Missing(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "not a regular file",
            ));
        }
        // Clone before inserting: retaining a DashMap read guard here can deadlock.
        let previous = self.infos.get(path).map(|entry| Arc::clone(entry.value()));
        match self.file_info(path, meta, previous.as_ref()) {
            Ok(info) => {
                if !previous.is_some_and(|previous| Arc::ptr_eq(&previous, &info)) {
                    insert_bounded(
                        &self.infos,
                        path.to_owned(),
                        Arc::clone(&info),
                        self.limits.max_entries,
                    );
                }
                Lookup::Found(info)
            }
            Err(e) => Lookup::Invalid(e),
        }
    }

    // What `lookup` answers when it has nothing to hash or canonicalize: a
    // 404 for a path that names no regular file, or the cached info when a
    // stat of the file and its sidecars shows them all unchanged. `None` when
    // `lookup` has (possibly slow) work to do.
    #[cfg(feature = "net-h1-server")]
    fn lookup_unchanged(&self, path: &Path) -> Option<Lookup> {
        let meta = match std::fs::metadata(path) {
            Ok(meta) => meta,
            Err(e) => return Some(Lookup::Missing(e)),
        };
        if !meta.is_file() {
            return Some(Lookup::Missing(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "not a regular file",
            )));
        }
        let previous = self
            .infos
            .get(path)
            .map(|entry| Arc::clone(entry.value()))?;
        if FileStamp::from_metadata(&meta).ok()? != previous.original.stamp {
            return None;
        }
        let unchanged = match sidecar_paths(path) {
            Some([gz, br, zstd]) => {
                sidecar_unchanged(&gz, previous.gz_info.as_ref())
                    && sidecar_unchanged(&br, previous.br_info.as_ref())
                    && sidecar_unchanged(&zstd, previous.zstd_info.as_ref())
            }
            None => {
                previous.gz_info.is_none()
                    && previous.br_info.is_none()
                    && previous.zstd_info.is_none()
            }
        };
        unchanged.then_some(Lookup::Found(previous))
    }

    fn file_info(
        &self,
        path: &Path,
        meta: Metadata,
        previous: Option<&Arc<FileInfo>>,
    ) -> std::io::Result<Arc<FileInfo>> {
        let old = previous.map(Arc::as_ref);
        let original = self.version(path, meta, old.map(|info| &info.original))?;
        let (mut gz_info, mut br_info, mut zstd_info) = (None, None, None);
        // Sidecars have independent lifetimes: probe them even when the source did
        // not change, and hash their own bytes rather than decorating the source tag.
        if let Some([gz, br, zstd]) = sidecar_paths(path) {
            gz_info = self.sidecar(gz, old.and_then(|info| info.gz_info.as_ref()))?;
            br_info = self.sidecar(br, old.and_then(|info| info.br_info.as_ref()))?;
            zstd_info = self.sidecar(zstd, old.and_then(|info| info.zstd_info.as_ref()))?;
        }
        if let Some(previous) = previous
            && previous.original.same(&original)
            && same_version(&previous.gz_info, &gz_info)
            && same_version(&previous.br_info, &br_info)
            && same_version(&previous.zstd_info, &zstd_info)
        {
            return Ok(Arc::clone(previous));
        }
        let last_modified_str = httpdate::HttpDate::from(original.stamp.modified).to_string();
        Ok(Arc::new(FileInfo {
            original,
            mime_type: mime_for_path(path).to_string(),
            last_modified_str,
            gz_info,
            br_info,
            zstd_info,
        }))
    }

    fn sidecar(
        &self,
        path: PathBuf,
        previous: Option<&FileVersion>,
    ) -> std::io::Result<Option<FileVersion>> {
        match std::fs::metadata(&path) {
            Ok(meta) if meta.is_file() => self.version(&path, meta, previous).map(Some),
            Ok(_) => Ok(None),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn version(
        &self,
        path: &Path,
        meta: Metadata,
        previous: Option<&FileVersion>,
    ) -> std::io::Result<FileVersion> {
        if !meta.is_file() {
            return Err(std::io::Error::other("expected a regular file"));
        }
        let stamp = FileStamp::from_metadata(&meta)?;
        if let Some(previous) = previous
            && previous.stamp == stamp
        {
            return Ok(previous.clone());
        }
        // Find the validator by the file itself: case variants and symlinks of
        // one file share it instead of hashing the file again.
        let canonical = cache_path(path)?;
        let known = self
            .versions
            .get(&canonical)
            .map(|entry| entry.value().clone());
        if let Some((known_stamp, etag)) = known
            && known_stamp == stamp
        {
            return Ok(FileVersion {
                path: canonical,
                stamp,
                etag,
            });
        }
        let version = if stamp.size > self.limits.max_hashed_file_size {
            FileVersion {
                path: canonical,
                etag: metadata_etag(&stamp),
                stamp,
            }
        } else {
            #[cfg(test)]
            self.hashes.fetch_add(1, Ordering::Relaxed);
            hash_file(canonical)?
        };
        insert_bounded(
            &self.versions,
            Arc::clone(&version.path),
            (version.stamp.clone(), version.etag.clone()),
            self.limits.max_entries,
        );
        Ok(version)
    }

    fn compressed(&self, key: &CompressedKey) -> Option<Compressed> {
        self.compressed.get(key).map(|entry| Compressed {
            etag: entry.etag.clone(),
            len: entry.len,
            body: entry.body.clone(),
        })
    }

    fn store_compressed(&self, key: CompressedKey, etag: String, body: Bytes) -> Compressed {
        let len = body.len();
        let result = Compressed {
            etag: etag.clone(),
            len,
            body: Some(body.clone()),
        };
        // A body over the whole budget is not kept, but its validator is.
        let kept = (len <= self.limits.max_compressed_bytes).then_some(body);
        if kept.is_some() {
            // Count before inserting: an eviction never subtracts bytes not yet added.
            self.compressed_bytes.fetch_add(len, Ordering::Relaxed);
        }
        if self.compressed.len() >= self.limits.max_entries && !self.compressed.contains_key(&key) {
            let mut keep = true;
            self.compressed.retain(|_, entry| {
                keep = !keep;
                if !keep && let Some(body) = &entry.body {
                    self.release_bytes(body.len());
                }
                keep
            });
        }
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        let entry = CompressedEntry {
            etag,
            len,
            body: kept,
            seq,
        };
        if let Some(old) = self.compressed.insert(key, entry)
            && let Some(body) = old.body
        {
            self.release_bytes(body.len());
        }
        self.trim_compressed();
        result
    }

    fn release_bytes(&self, len: usize) {
        let _ = self
            .compressed_bytes
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |used| {
                Some(used.saturating_sub(len))
            });
    }

    // Drop the oldest bodies until three quarters of the byte budget is used.
    fn trim_compressed(&self) {
        let budget = self.limits.max_compressed_bytes;
        let used = self.compressed_bytes.load(Ordering::Relaxed);
        if used <= budget {
            return;
        }
        let mut bodies: Vec<(u64, usize)> = self
            .compressed
            .iter()
            .filter_map(|entry| entry.body.as_ref().map(|body| (entry.seq, body.len())))
            .collect();
        bodies.sort_unstable();
        let mut excess = used.saturating_sub(budget - budget / 4);
        let mut cutoff = None;
        for (seq, len) in bodies {
            if excess == 0 {
                break;
            }
            excess = excess.saturating_sub(len);
            cutoff = Some(seq);
        }
        let Some(cutoff) = cutoff else {
            return;
        };
        for mut entry in self.compressed.iter_mut() {
            if entry.seq <= cutoff
                && let Some(body) = entry.body.take()
            {
                self.release_bytes(body.len());
            }
        }
    }

    fn compression_permit(&self) -> Option<CompressionPermit> {
        let max = self.limits.max_concurrent_compressions;
        self.compressing
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < max).then_some(n + 1)
            })
            .ok()?;
        Some(CompressionPermit(Arc::clone(&self.compressing)))
    }
}

// The path that keys a file's validators and is opened to serve it: canonical,
// so every spelling of one file shares them. Some Windows drives (RAM disks,
// some network and virtual drives) cannot be canonicalized; key those by the
// absolute path instead of failing every request.
fn cache_path(path: &Path) -> std::io::Result<Arc<Path>> {
    match std::fs::canonicalize(path) {
        Ok(canonical) => Ok(canonical.into()),
        Err(_) => Ok(std::path::absolute(path)?.into()),
    }
}

// Hash through a bounded buffer, not an allocation the size of the file.
// Retry if a publisher changes or replaces the file while it is being hashed.
fn hash_file(path: Arc<Path>) -> std::io::Result<FileVersion> {
    for _ in 0..3 {
        let mut file = std::fs::File::open(&path)?;
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(std::io::Error::other("expected a regular file"));
        }
        let before = FileStamp::from_metadata(&meta)?;
        let mut digest = Sha256::new();
        let mut buffer = [0u8; 64 * 1024];
        let mut size = 0u64;
        loop {
            let count = match file.read(&mut buffer) {
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                result => result?,
            };
            if count == 0 {
                break;
            }
            digest.update(&buffer[..count]);
            size += count as u64;
        }
        let after = FileStamp::from_metadata(&file.metadata()?)?;
        let current = FileStamp::from_metadata(&std::fs::metadata(&path)?)?;
        if before == after && after == current && size == after.size {
            return Ok(FileVersion {
                path,
                stamp: after,
                etag: digest_etag(&digest.finalize()),
            });
        }
    }
    Err(std::io::Error::other(
        "file changed while generating its ETag",
    ))
}

// The validator of a file too large to hash on the request path: its size and
// modification time, as nginx uses. Unlike an inode, both survive copying a
// deployment to several servers.
fn metadata_etag(stamp: &FileStamp) -> String {
    let (sign, age) = match stamp.modified.duration_since(SystemTime::UNIX_EPOCH) {
        Ok(age) => ("", age),
        Err(before) => ("-", before.duration()),
    };
    format!(
        "\"meta-{:x}-{sign}{:x}.{:x}\"",
        stamp.size,
        age.as_secs(),
        age.subsec_nanos()
    )
}

fn dynamic_key(info: &FileInfo, encoding: &EncodingType) -> Option<CompressedKey> {
    let compressed = matches!(
        encoding,
        EncodingType::Gzip { .. } | EncodingType::Br { .. } | EncodingType::Zstd { .. }
    );
    (compressed && selected_file_version(info, encoding).is_none()).then(|| CompressedKey {
        path: Arc::clone(&info.original.path),
        stamp: info.original.stamp.clone(),
        encoding: encoding.clone(),
    })
}

// Read and compress the source version, then cache the result. The permit
// bounds how many compressions run at once.
fn compress_into(
    cache: &CacheInner,
    source: &FileVersion,
    key: CompressedKey,
    _permit: CompressionPermit,
) -> std::io::Result<Compressed> {
    #[cfg(test)]
    cache.compressions.fetch_add(1, Ordering::Relaxed);
    let (body, etag) = compress_file(source, &key.encoding)?;
    Ok(cache.store_compressed(key, etag, body))
}

fn compress_file(
    source: &FileVersion,
    encoding: &EncodingType,
) -> std::io::Result<(Bytes, String)> {
    // Compress the bytes the source metadata describes. The size thresholds
    // bound this allocation. Hash the exact encoded bytes, so compression
    // settings and encoder upgrades cannot reuse a stale tag.
    let mut file = std::fs::File::open(&source.path)?;
    ensure_unchanged(&file.metadata()?, &source.stamp, &source.path)?;
    let size = usize::try_from(source.stamp.size).map_err(std::io::Error::other)?;
    let mut input = Vec::with_capacity(size);
    file.by_ref()
        .take(source.stamp.size.saturating_add(1))
        .read_to_end(&mut input)?;
    if input.len() != size {
        return Err(file_changed(&source.path));
    }
    ensure_unchanged(&file.metadata()?, &source.stamp, &source.path)?;
    let bytes = match encoding {
        EncodingType::Gzip { level } => encode_gzip(&input, *level)?,
        EncodingType::Br {
            buffer_size,
            quality,
            lgwindow,
        } => encode_brotli(&input, *buffer_size, *quality, *lgwindow)?,
        EncodingType::Zstd { level } => encode_zstd(&input, *level)?,
        _ => {
            return Err(std::io::Error::other(
                "expected a compressed representation",
            ));
        }
    };
    let tag = rep_etag(
        &digest_etag(&Sha256::digest(&bytes)),
        Some(encoding.as_str()),
    );
    Ok((bytes, tag))
}

enum Compression {
    Done(Compressed),
    // Every compression slot is busy.
    Busy,
    Failed(std::io::Error),
}

// Slow file system and CPU work (canonicalize, hashing, whole-file
// compression) of `serve_h1`, off the `may` worker threads: a worker blocked
// here would stall every coroutine scheduled on it. Cheap `stat`s of an
// unchanged file stay inline (see `lookup_now`). A small, fixed set of OS
// threads runs the jobs; the coroutine waits on a `may` channel, which parks
// only the coroutine. The queue is bounded: when it is full, or no thread
// could be started, the job runs inline as before. Streaming reads of the
// body stay inline: each is one bounded read, usually from the page cache.
#[cfg(feature = "net-h1-server")]
mod blocking {
    use std::sync::{
        Arc, Mutex, OnceLock, PoisonError,
        mpsc::{Receiver, SyncSender, TrySendError, sync_channel},
    };

    type Job = Box<dyn FnOnce() + Send>;

    const MAX_THREADS: usize = 16;
    const QUEUED_JOBS_PER_THREAD: usize = 64;

    fn pool() -> Option<&'static SyncSender<Job>> {
        static POOL: OnceLock<Option<SyncSender<Job>>> = OnceLock::new();
        POOL.get_or_init(|| {
            let threads = std::thread::available_parallelism()
                .map_or(2, |n| n.get())
                .clamp(2, MAX_THREADS);
            let (tx, rx) = sync_channel::<Job>(threads * QUEUED_JOBS_PER_THREAD);
            let rx = Arc::new(Mutex::new(rx));
            let mut started = 0;
            for index in 0..threads {
                let rx = Arc::clone(&rx);
                if std::thread::Builder::new()
                    .name(format!("sib-file-io-{index}"))
                    .spawn(move || worker(&rx))
                    .is_ok()
                {
                    started += 1;
                }
            }
            (started > 0).then_some(tx)
        })
        .as_ref()
    }

    fn worker(rx: &Mutex<Receiver<Job>>) {
        loop {
            // Hold the lock only to take a job, not while running it.
            let job = rx.lock().unwrap_or_else(PoisonError::into_inner).recv();
            let Ok(job) = job else {
                return;
            };
            // A panicking job drops its result sender, which fails its caller;
            // the thread keeps serving the others.
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(job));
        }
    }

    /// Run `f` on the file I/O threads and wait for it without blocking the
    /// `may` worker. From a plain thread this simply blocks that thread. Fails
    /// only if `f` panicked.
    pub(super) fn run<R: Send + 'static>(
        f: impl FnOnce() -> R + Send + 'static,
    ) -> std::io::Result<R> {
        let (tx, rx) = may::sync::mpsc::channel();
        let job: Job = Box::new(move || {
            let _ = tx.send(f());
        });
        match pool() {
            Some(pool) => match pool.try_send(job) {
                Ok(()) => {}
                Err(TrySendError::Full(job) | TrySendError::Disconnected(job)) => job(),
            },
            None => job(),
        }
        rx.recv()
            .map_err(|_| std::io::Error::other("a file I/O job failed"))
    }
}

// A few `stat`s answer most requests (a cache hit, or a missing file): run
// them inline rather than queue them behind hashing and compression jobs.
// Only a lookup that may hash or canonicalize goes to the file I/O threads.
#[cfg(feature = "net-h1-server")]
fn lookup_now(path: &Path, cache: &FileCache) -> Lookup {
    if let Some(lookup) = cache.inner.lookup_unchanged(path) {
        return lookup;
    }
    let (inner, path) = (Arc::clone(&cache.inner), path.to_owned());
    blocking::run(move || inner.lookup(&path)).unwrap_or_else(Lookup::Invalid)
}

#[cfg(feature = "net-h1-server")]
fn compress_now(cache: &FileCache, info: &FileInfo, key: CompressedKey) -> Compression {
    let Some(permit) = cache.inner.compression_permit() else {
        return Compression::Busy;
    };
    let (inner, source) = (Arc::clone(&cache.inner), info.original.clone());
    match blocking::run(move || compress_into(&inner, &source, key, permit)) {
        Ok(Ok(compressed)) => Compression::Done(compressed),
        Ok(Err(e)) | Err(e) => Compression::Failed(e),
    }
}

#[cfg(any(
    feature = "net-h2-server",
    all(feature = "net-h3-server", target_os = "linux")
))]
async fn compress_async(cache: &FileCache, info: &FileInfo, key: CompressedKey) -> Compression {
    let Some(permit) = cache.inner.compression_permit() else {
        return Compression::Busy;
    };
    #[cfg(feature = "rt-tokio")]
    let result = {
        let (inner, source) = (Arc::clone(&cache.inner), info.original.clone());
        match tokio::task::spawn_blocking(move || compress_into(&inner, &source, key, permit)).await
        {
            Ok(result) => result,
            Err(e) => Err(std::io::Error::other(e)),
        }
    };
    // Glommio runs one executor per thread: compress on its blocking pool,
    // not on the thread that drives the connections.
    #[cfg(all(not(feature = "rt-tokio"), feature = "rt-glommio", target_os = "linux"))]
    let result = {
        let (inner, source) = (Arc::clone(&cache.inner), info.original.clone());
        glommio::executor()
            .spawn_blocking(move || compress_into(&inner, &source, key, permit))
            .await
    };
    #[cfg(not(any(feature = "rt-tokio", all(feature = "rt-glommio", target_os = "linux"))))]
    let result = compress_into(&cache.inner, &info.original, key, permit);
    match result {
        Ok(compressed) => Compression::Done(compressed),
        Err(e) => Compression::Failed(e),
    }
}

#[cfg(any(
    feature = "net-h2-server",
    all(feature = "net-h3-server", target_os = "linux")
))]
async fn lookup_async(path: &Path, cache: &FileCache) -> Lookup {
    // Stat, canonicalize and maybe hash: all blocking file system work.
    #[cfg(feature = "rt-tokio")]
    {
        let (inner, path) = (Arc::clone(&cache.inner), path.to_owned());
        match tokio::task::spawn_blocking(move || inner.lookup(&path)).await {
            Ok(lookup) => lookup,
            Err(e) => Lookup::Invalid(std::io::Error::other(e)),
        }
    }
    #[cfg(all(not(feature = "rt-tokio"), feature = "rt-glommio", target_os = "linux"))]
    {
        let (inner, path) = (Arc::clone(&cache.inner), path.to_owned());
        glommio::executor()
            .spawn_blocking(move || inner.lookup(&path))
            .await
    }
    #[cfg(not(any(feature = "rt-tokio", all(feature = "rt-glommio", target_os = "linux"))))]
    cache.inner.lookup(path)
}

const NOSNIFF: HeaderValue = HeaderValue::from_static("nosniff");

// The headers that describe the selected representation. Every response that
// carries it, compressed on the fly, from a sidecar or identity, sends the
// same set: a compressed upload served as an attachment must not render inline.
fn representation_headers(
    headers: &mut HeaderMap,
    info: &FileInfo,
    etag: HeaderValue,
    last_modified: HeaderValue,
    opts: &ServeOptions<'_>,
) -> std::io::Result<()> {
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_str(&info.mime_type).map_err(std::io::Error::other)?,
    );
    headers.insert(header::LAST_MODIFIED, last_modified);
    headers.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_str(opts.content_disposition).map_err(std::io::Error::other)?,
    );
    headers.insert(header::ETAG, etag);
    // Browsers must not sniff a served upload into an executable type.
    headers.insert(header::X_CONTENT_TYPE_OPTIONS, NOSNIFF);
    Ok(())
}

// An HTTP-date, or `None` when the value is not one; such a precondition is
// then ignored (RFC 9110 sections 13.1.3 and 13.1.4).
fn parse_http_date(value: &HeaderValue) -> Option<SystemTime> {
    let date: httpdate::HttpDate = value.to_str().ok()?.trim().parse().ok()?;
    Some(date.into())
}

// A modification time at the one-second granularity of HTTP-dates.
fn http_seconds(time: SystemTime) -> SystemTime {
    httpdate::HttpDate::from(time).into()
}

// Whether an If-Range validator still names the representation a range would
// be taken from: an exact strong entity tag, or exactly its Last-Modified date.
// A date is a strong validator only if the file was modified at least one
// second before `now`, the response's Date (RFC 9110 sections 8.8.2.2 and
// 13.1.5): a second write within that second would keep the same date.
fn if_range_matches(
    validator: &HeaderValue,
    etag: &str,
    modified: SystemTime,
    now: SystemTime,
) -> bool {
    let Ok(value) = validator.to_str() else {
        return false;
    };
    let value = value.trim();
    if value.starts_with("W/") {
        // A weak tag never matches (RFC 9110 section 13.1.5).
        return false;
    }
    if value.starts_with('"') {
        return value == etag;
    }
    let strong = now
        .duration_since(modified)
        .is_ok_and(|age| age >= Duration::from_secs(1));
    strong && parse_http_date(validator).is_some_and(|date| date == http_seconds(modified))
}

fn file_vary_header(allow_ranges: bool) -> HeaderValue {
    // A cache must not satisfy an identity range from a stored compressed response.
    HeaderValue::from_static(if allow_ranges {
        "Accept-Encoding, Range"
    } else {
        "Accept-Encoding"
    })
}

#[derive(Clone, Copy)]
struct ServeOptions<'a> {
    encoding_order: &'a [EncodingType],
    // Smallest and largest file to compress on the fly.
    compress_sizes: (u64, u64),
    content_disposition: &'a str,
    allow_ranges: bool,
    close_on_error: bool,
    disable_content_length: bool,
}

// A whole response that needs no bytes from the file.
struct Prepared {
    status: StatusCode,
    headers: HeaderMap,
    body: Bytes,
}

// A response whose body is `start..end` of `version`. Nothing is staged on the
// session yet: the caller opens the file first, so a failure there still gets a
// clean error response.
struct FilePlan {
    status: StatusCode,
    headers: HeaderMap,
    version: FileVersion,
    start: u64,
    end: u64,
}

enum Plan {
    Respond(Prepared),
    File(FilePlan),
    // The response needs a compressed body whose validator alone was cached.
    NeedBody,
}

struct Selection {
    encoding: EncodingType,
    range: Option<HeaderValue>,
}

fn error_response(status: StatusCode, opts: &ServeOptions<'_>) -> Prepared {
    let mut headers = get_error_headers!(opts.close_on_error);
    headers.insert(header::VARY, file_vary_header(opts.allow_ranges));
    Prepared {
        status,
        headers,
        body: Bytes::new(),
    }
}

// Every compression slot is busy. Send the identity representation instead,
// unless the client refuses it or an If-Match condition may name the
// compressed one: then ask it to retry rather than answer 406 or 412 for a
// representation it did not select.
fn busy_response<S: Session>(
    session: &S,
    info: &FileInfo,
    opts: &ServeOptions<'_>,
) -> Option<Prepared> {
    let identity_acceptable = session
        .req_header(&header::ACCEPT_ENCODING)
        .is_none_or(|accept| {
            let mime_type: Mime = info
                .mime_type
                .parse()
                .unwrap_or(mime::APPLICATION_OCTET_STREAM);
            choose_encoding(&accept, &mime_type, &[EncodingType::None]) == EncodingType::None
        });
    if identity_acceptable && session.req_header(&header::IF_MATCH).is_none() {
        return None;
    }
    let mut response = error_response(StatusCode::SERVICE_UNAVAILABLE, opts);
    response
        .headers
        .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
    Some(response)
}

fn compression_error(info: &FileInfo, e: std::io::Error, opts: &ServeOptions<'_>) -> Prepared {
    error!(
        "Compression failed for {}: {e}",
        info.original.path.display()
    );
    error_response(StatusCode::INTERNAL_SERVER_ERROR, opts)
}

fn lookup_response(
    lookup: Lookup,
    path: &Path,
    opts: &ServeOptions<'_>,
) -> Result<Arc<FileInfo>, Box<Prepared>> {
    match lookup {
        Lookup::Found(info) => Ok(info),
        // A missing path (or one that names no regular file) is a client error,
        // not a server fault: log it quietly. So is a file that vanished while
        // it was being validated.
        Lookup::Missing(e) => not_found(path, &e, opts),
        Lookup::Invalid(e) if e.kind() == std::io::ErrorKind::NotFound => not_found(path, &e, opts),
        Lookup::Invalid(e) => {
            error!("Failed to validate file {}: {e}", path.display());
            Err(Box::new(Prepared {
                status: StatusCode::INTERNAL_SERVER_ERROR,
                headers: get_error_headers!(opts.close_on_error),
                body: Bytes::new(),
            }))
        }
    }
}

fn not_found(
    path: &Path,
    e: &std::io::Error,
    opts: &ServeOptions<'_>,
) -> Result<Arc<FileInfo>, Box<Prepared>> {
    debug!("File server has no file at {}: {e}", path.display());
    Err(Box::new(Prepared {
        status: StatusCode::NOT_FOUND,
        headers: get_error_headers!(opts.close_on_error),
        body: Bytes::new(),
    }))
}

fn select<S: Session>(session: &S, info: &FileInfo, opts: &ServeOptions<'_>) -> Selection {
    let range = if opts.allow_ranges && session.req_method() == http::Method::GET {
        session.req_header(&header::RANGE)
    } else {
        None
    };
    // Asset offsets refer to the original file. Disable sidecars as well as
    // on-the-fly compression, but still reject an explicit identity exclusion.
    let encoding_order: &[EncodingType] = if range.is_some() {
        &[EncodingType::None]
    } else {
        opts.encoding_order
    };
    let mime_type: Mime = info
        .mime_type
        .parse()
        .unwrap_or(mime::APPLICATION_OCTET_STREAM);
    let encoding = match session.req_header(&header::ACCEPT_ENCODING) {
        Some(val) => choose_encoding(&val, &mime_type, encoding_order),
        _ => EncodingType::None,
    };
    let (min_size, max_size) = opts.compress_sizes;
    let size = info.original.stamp.size;
    // A precompressed sidecar is still served for these types: its publisher
    // chose to compress the file.
    let can_compress =
        size >= min_size && size <= max_size && range.is_none() && !already_compressed(&mime_type);
    Selection {
        encoding: available_file_encoding(info, encoding, can_compress),
        range,
    }
}

// Decide the response. `dynamic` is the on-the-fly compressed representation
// when the selection needs one; its cached validator answers preconditions
// and HEAD without compressing.
fn plan<S: Session>(
    session: &S,
    info: &FileInfo,
    selection: &Selection,
    dynamic: Option<&Compressed>,
    opts: &ServeOptions<'_>,
) -> std::io::Result<Plan> {
    let encoding = &selection.encoding;
    // Normal request errors (such as 406) win over preconditions.
    if *encoding == EncodingType::NotAcceptable {
        return Ok(Plan::Respond(error_response(
            StatusCode::NOT_ACCEPTABLE,
            opts,
        )));
    }
    let applied_encoding = match encoding {
        EncodingType::None | EncodingType::NotAcceptable => None,
        _ => Some(encoding.as_str()),
    };
    let selected = selected_file_version(info, encoding);
    let etag = match (selected, dynamic) {
        (Some(version), _) => rep_etag(&version.etag, applied_encoding),
        (None, Some(dynamic)) => dynamic.etag.clone(),
        (None, None) => return Err(std::io::Error::other("no file representation to serve")),
    };

    // Preconditions in the order of RFC 9110 section 13.2.2. If-Match must run
    // before If-None-Match, range handling and the body.
    let modified = info.original.stamp.modified;
    if session.req_header(&header::IF_MATCH).is_some() {
        if !if_match_satisfied(&session.req_headers(), &etag) {
            return Ok(Plan::Respond(error_response(
                StatusCode::PRECONDITION_FAILED,
                opts,
            )));
        }
    } else if let Some(since) = session
        .req_header(&header::IF_UNMODIFIED_SINCE)
        .and_then(|value| parse_http_date(&value))
        && http_seconds(modified) > since
    {
        return Ok(Plan::Respond(error_response(
            StatusCode::PRECONDITION_FAILED,
            opts,
        )));
    }

    let mut headers = HeaderMap::new();
    headers.insert(header::VARY, file_vary_header(opts.allow_ranges));
    if let Some(enc) = applied_encoding {
        headers.insert(header::CONTENT_ENCODING, HeaderValue::from_static(enc));
    }
    let etag_value = HeaderValue::from_str(&etag).map_err(std::io::Error::other)?;
    let last_modified =
        HeaderValue::from_str(&info.last_modified_str).map_err(std::io::Error::other)?;

    let method = session.req_method();
    let safe_method = method == http::Method::GET || method == http::Method::HEAD;
    let not_modified = match session.req_header(&header::IF_NONE_MATCH) {
        Some(value) => {
            if if_none_match_contains(&value, &etag) {
                if !safe_method {
                    return Ok(Plan::Respond(error_response(
                        StatusCode::PRECONDITION_FAILED,
                        opts,
                    )));
                }
                true
            } else {
                false
            }
        }
        // Only evaluated without If-None-Match, and only for GET and HEAD.
        None => {
            safe_method
                && session
                    .req_header(&header::IF_MODIFIED_SINCE)
                    .and_then(|value| parse_http_date(&value))
                    .is_some_and(|since| http_seconds(modified) <= since)
        }
    };
    if not_modified {
        headers.insert(header::ETAG, etag_value);
        headers.insert(header::LAST_MODIFIED, last_modified);
        headers.insert(header::X_CONTENT_TYPE_OPTIONS, NOSNIFF);
        return Ok(Plan::Respond(Prepared {
            status: StatusCode::NOT_MODIFIED,
            headers,
            body: Bytes::new(),
        }));
    }

    let head = method == http::Method::HEAD;
    // Every 200 and 206 carries the same representation headers, whichever
    // branch below produces its body.
    representation_headers(&mut headers, info, etag_value, last_modified, opts)?;
    let Some(version) = selected else {
        let Some(dynamic) = dynamic else {
            return Err(std::io::Error::other("no file representation to serve"));
        };
        let body = match (&dynamic.body, head) {
            (_, true) => Bytes::new(),
            (Some(body), false) => body.clone(),
            (None, false) => return Ok(Plan::NeedBody),
        };
        if !opts.disable_content_length {
            headers.insert(header::CONTENT_LENGTH, HeaderValue::from(dynamic.len));
        }
        return Ok(Plan::Respond(Prepared {
            status: StatusCode::OK,
            headers,
            body,
        }));
    };

    let total_size = version.stamp.size;
    // A Range with an If-Range that no longer names this representation gets
    // the complete representation, never bytes of a different version.
    let range = match &selection.range {
        Some(range)
            if session
                .req_header(&header::IF_RANGE)
                .is_none_or(|validator| {
                    if_range_matches(&validator, &etag, modified, SystemTime::now())
                }) =>
        {
            parse_byte_range(range, total_size)
        }
        _ => ByteRange::Ignored,
    };

    if range == ByteRange::Unsatisfiable {
        let mut response = error_response(StatusCode::RANGE_NOT_SATISFIABLE, opts);
        response.headers.insert(
            header::CONTENT_RANGE,
            HeaderValue::from_str(&format!("bytes */{total_size}"))
                .map_err(std::io::Error::other)?,
        );
        response
            .headers
            .insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
        return Ok(Plan::Respond(response));
    }

    let (status, start, end) = if let ByteRange::Satisfiable(r) = range {
        headers.insert(
            header::CONTENT_RANGE,
            HeaderValue::from_str(&format!("bytes {}-{}/{}", r.start, r.end - 1, total_size))
                .map_err(std::io::Error::other)?,
        );
        (StatusCode::PARTIAL_CONTENT, r.start, r.end)
    } else {
        (StatusCode::OK, 0, total_size)
    };
    if !opts.disable_content_length {
        headers.insert(header::CONTENT_LENGTH, HeaderValue::from(end - start));
    }
    if opts.allow_ranges {
        headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    }

    if head {
        return Ok(Plan::Respond(Prepared {
            status,
            headers,
            body: Bytes::new(),
        }));
    }
    Ok(Plan::File(FilePlan {
        status,
        headers,
        version: version.clone(),
        start,
        end,
    }))
}

#[cfg(feature = "net-h1-server")]
fn send_prepared<S: BlockingSession>(session: &mut S, response: Prepared) -> std::io::Result<()> {
    session
        .status_code(response.status)
        .headers(&response.headers)?
        .body(response.body)
        .eom()
}

#[cfg(any(
    feature = "net-h2-server",
    all(feature = "net-h3-server", target_os = "linux")
))]
async fn send_prepared_async<S: Session>(
    session: &mut S,
    response: Prepared,
) -> std::io::Result<()> {
    session
        .status_code(response.status)
        .headers(&response.headers)?
        .body(response.body)
        .eom_async()
        .await
}

// Answer every response that needs no bytes from the file, or return what to
// send from it.
#[cfg(feature = "net-h1-server")]
fn prepare<S: BlockingSession>(
    session: &mut S,
    info: &FileInfo,
    cache: &FileCache,
    opts: &ServeOptions<'_>,
) -> std::io::Result<Option<FilePlan>> {
    let mut selection = select(session, info, opts);
    let mut dynamic = None;
    let mut need_body = false;
    // Two rounds at most: the second compresses again when only the validator
    // was still cached and the response needs the body.
    loop {
        if let Some(key) = dynamic_key(info, &selection.encoding) {
            if dynamic.is_none() {
                dynamic = cache.inner.compressed(&key);
            }
            if dynamic.is_none() || need_body {
                match compress_now(cache, info, key) {
                    Compression::Done(compressed) => dynamic = Some(compressed),
                    Compression::Busy => {
                        if let Some(response) = busy_response(session, info, opts) {
                            return send_prepared(session, response).map(|()| None);
                        }
                        selection.encoding = EncodingType::None;
                        dynamic = None;
                    }
                    Compression::Failed(e) => {
                        return send_prepared(session, compression_error(info, e, opts))
                            .map(|()| None);
                    }
                }
            }
        }
        match plan(session, info, &selection, dynamic.as_ref(), opts)? {
            Plan::Respond(response) => return send_prepared(session, response).map(|()| None),
            Plan::File(file) => return Ok(Some(file)),
            Plan::NeedBody if !need_body => need_body = true,
            Plan::NeedBody => return Err(std::io::Error::other("compressed body unavailable")),
        }
    }
}

#[cfg(any(
    feature = "net-h2-server",
    all(feature = "net-h3-server", target_os = "linux")
))]
async fn prepare_async<S: Session>(
    session: &mut S,
    info: &FileInfo,
    cache: &FileCache,
    opts: &ServeOptions<'_>,
) -> std::io::Result<Option<FilePlan>> {
    let mut selection = select(session, info, opts);
    let mut dynamic = None;
    let mut need_body = false;
    loop {
        if let Some(key) = dynamic_key(info, &selection.encoding) {
            if dynamic.is_none() {
                dynamic = cache.inner.compressed(&key);
            }
            if dynamic.is_none() || need_body {
                match compress_async(cache, info, key).await {
                    Compression::Done(compressed) => dynamic = Some(compressed),
                    Compression::Busy => {
                        if let Some(response) = busy_response(session, info, opts) {
                            return send_prepared_async(session, response).await.map(|()| None);
                        }
                        selection.encoding = EncodingType::None;
                        dynamic = None;
                    }
                    Compression::Failed(e) => {
                        return send_prepared_async(session, compression_error(info, e, opts))
                            .await
                            .map(|()| None);
                    }
                }
            }
        }
        match plan(session, info, &selection, dynamic.as_ref(), opts)? {
            Plan::Respond(response) => {
                return send_prepared_async(session, response).await.map(|()| None);
            }
            Plan::File(file) => return Ok(Some(file)),
            Plan::NeedBody if !need_body => need_body = true,
            Plan::NeedBody => return Err(std::io::Error::other("compressed body unavailable")),
        }
    }
}

// Once body streaming starts, an error must close the connection: the client
// still expects the advertised bytes and cannot parse a second HTTP response.
#[cfg(any(feature = "net-h1-server", feature = "net-h2-server"))]
fn abort_file_stream(error: std::io::Error) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::ConnectionAborted, error)
}

fn stream_threshold(configured: u64) -> u64 {
    if configured == 0 {
        256 * 1024
    } else {
        configured
    }
}

// Open the version an ETag describes at `start`, failing if the path now
// names another file or the file changed.
#[cfg(feature = "net-h1-server")]
fn open_version(version: &FileVersion, start: u64) -> std::io::Result<std::fs::File> {
    use std::io::{Seek, SeekFrom};
    let mut file = std::fs::File::open(&version.path)?;
    ensure_unchanged(&file.metadata()?, &version.stamp, &version.path)?;
    file.seek(SeekFrom::Start(start))?;
    Ok(file)
}

#[cfg(feature = "net-h1-server")]
pub fn serve_h1<S: H1Streaming>(
    session: &mut S,
    path: &Path,
    file_cache: &FileCache,
    encoding_order: &[EncodingType],
    min_max_compress_thresholds: (u64, u64),
    stream_threshold_and_chunk_size: (u64, usize),
    content_disposition_allow_ranges: (&str, bool),
) -> std::io::Result<()> {
    let opts = ServeOptions {
        encoding_order,
        compress_sizes: min_max_compress_thresholds,
        content_disposition: content_disposition_allow_ranges.0,
        allow_ranges: content_disposition_allow_ranges.1,
        close_on_error: true,
        disable_content_length: false,
    };
    let info = match lookup_response(lookup_now(path, file_cache), path, &opts) {
        Ok(info) => info,
        Err(response) => return send_prepared(session, *response),
    };
    let Some(plan) = prepare(session, &info, file_cache, &opts)? else {
        return Ok(());
    };
    let bytes_to_send = plan.end - plan.start;
    if bytes_to_send == 0 {
        return send_prepared(
            session,
            Prepared {
                status: plan.status,
                headers: plan.headers,
                body: Bytes::new(),
            },
        );
    }

    // Send the bytes the ETag describes: open the file and check it is still
    // that version before staging any header.
    let mut file = match open_version(&plan.version, plan.start) {
        Ok(file) => file,
        Err(e) => {
            error!("Failed to open file {}: {e}", plan.version.path.display());
            return send_prepared(
                session,
                error_response(StatusCode::INTERNAL_SERVER_ERROR, &opts),
            );
        }
    };

    // Snapshot small responses before headers. mmap could fault if a file
    // is truncated during delivery, and stale ranges could panic on slicing.
    if bytes_to_send < stream_threshold(stream_threshold_and_chunk_size.0) {
        let body = usize::try_from(bytes_to_send)
            .map_err(std::io::Error::other)
            .and_then(|size| {
                let mut body = vec![0; size];
                file.read_exact(&mut body)?;
                Ok(Bytes::from(body))
            });
        return match body {
            Ok(body) => send_prepared(
                session,
                Prepared {
                    status: plan.status,
                    headers: plan.headers,
                    body,
                },
            ),
            Err(e) => {
                error!("Failed to read file {}: {e}", plan.version.path.display());
                send_prepared(
                    session,
                    error_response(StatusCode::INTERNAL_SERVER_ERROR, &opts),
                )
            }
        };
    }

    session.status_code(plan.status).headers(&plan.headers)?;
    session.start_h1_streaming().map_err(abort_file_stream)?;

    let stream_chunk = if stream_threshold_and_chunk_size.1 == 0 {
        64 * 1024 // 64 KB
    } else {
        stream_threshold_and_chunk_size.1
    };
    let mut remaining = bytes_to_send;
    let mut buf = vec![0u8; remaining.min(stream_chunk as u64) as usize];
    while remaining > 0 {
        let to_read = remaining.min(buf.len() as u64) as usize;
        let n = match file.read(&mut buf[..to_read]) {
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            result => result.map_err(abort_file_stream)?,
        };
        if n == 0 {
            return Err(abort_file_stream(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "file ended before the advertised response length",
            )));
        }
        remaining -= n as u64;
        session
            .send_h1_data(&buf[..n], remaining == 0)
            .map_err(abort_file_stream)?;
    }
    Ok(())
}

#[cfg(any(
    feature = "net-h2-server",
    all(feature = "net-h3-server", target_os = "linux")
))]
async fn open_plan(plan: &FilePlan) -> std::io::Result<AsyncFileReader> {
    AsyncFileReader::open(
        &plan.version.path,
        plan.start,
        plan.end,
        Some(&plan.version.stamp),
    )
    .await
}

#[cfg(any(
    feature = "net-h2-server",
    all(feature = "net-h3-server", target_os = "linux")
))]
async fn read_plan_body(reader: &mut AsyncFileReader, plan: &FilePlan) -> std::io::Result<Bytes> {
    let size = usize::try_from(plan.end - plan.start).map_err(std::io::Error::other)?;
    reader.read_exact_bytes(size).await
}

// Send a body read before staging any header, or a clean 500.
#[cfg(any(
    feature = "net-h2-server",
    all(feature = "net-h3-server", target_os = "linux")
))]
async fn send_plan_body<S: Session>(
    session: &mut S,
    plan: FilePlan,
    body: std::io::Result<Bytes>,
    opts: &ServeOptions<'_>,
) -> std::io::Result<()> {
    match body {
        Ok(body) => {
            send_prepared_async(
                session,
                Prepared {
                    status: plan.status,
                    headers: plan.headers,
                    body,
                },
            )
            .await
        }
        Err(e) => {
            error!("Failed to read file {}: {e}", plan.version.path.display());
            send_prepared_async(
                session,
                error_response(StatusCode::INTERNAL_SERVER_ERROR, opts),
            )
            .await
        }
    }
}

// Read a small body whole before staging headers.
#[cfg(any(
    feature = "net-h2-server",
    all(feature = "net-h3-server", target_os = "linux")
))]
async fn read_small_body(
    reader: std::io::Result<AsyncFileReader>,
    plan: &FilePlan,
) -> std::io::Result<Bytes> {
    let mut reader = reader?;
    read_plan_body(&mut reader, plan).await
}

#[cfg(feature = "net-h2-server")]
pub async fn serve_h1_async<S: H1StreamingAsync>(
    session: &mut S,
    path: &Path,
    file_cache: &FileCache,
    encoding_order: &[EncodingType],
    min_max_compress_thresholds: (u64, u64),
    stream_threshold_and_chunk_size: (u64, usize),
    content_disposition_allow_ranges: (&str, bool),
) -> std::io::Result<()> {
    let opts = ServeOptions {
        encoding_order,
        compress_sizes: min_max_compress_thresholds,
        content_disposition: content_disposition_allow_ranges.0,
        allow_ranges: content_disposition_allow_ranges.1,
        close_on_error: true,
        disable_content_length: false,
    };
    let info = match lookup_response(lookup_async(path, file_cache).await, path, &opts) {
        Ok(info) => info,
        Err(response) => return send_prepared_async(session, *response).await,
    };
    // HEAD / 304 / 406 and other bodiless responses are sent here.
    let Some(plan) = prepare_async(session, &info, file_cache, &opts).await? else {
        return Ok(());
    };
    let bytes_to_send = plan.end - plan.start;
    if bytes_to_send == 0 {
        return send_plan_body(session, plan, Ok(Bytes::new()), &opts).await;
    }

    // Open the version the ETag describes before staging any header.
    let reader = open_plan(&plan).await;
    // Snapshot a small response before sending headers.
    if bytes_to_send < stream_threshold(stream_threshold_and_chunk_size.0) {
        let body = read_small_body(reader, &plan).await;
        return send_plan_body(session, plan, body, &opts).await;
    }
    let mut reader = match reader {
        Ok(reader) => reader,
        Err(e) => return send_plan_body(session, plan, Err(e), &opts).await,
    };

    // Large body: bounded H1 streaming with the known Content-Length.
    session.status_code(plan.status).headers(&plan.headers)?;
    session
        .start_h1_streaming_async()
        .await
        .map_err(abort_file_stream)?;
    pump_file(
        &mut reader,
        bytes_to_send,
        stream_threshold_and_chunk_size.1,
        async |chunk: Bytes, last: bool| session.send_h1_data_async(&chunk, last).await,
    )
    .await
    .map_err(abort_file_stream)
}

#[cfg(feature = "net-h2-server")]
pub async fn serve_h2<S: H2Streaming>(
    session: &mut S,
    path: &Path,
    file_cache: &FileCache,
    encoding_order: &[EncodingType],
    min_max_compress_thresholds: (u64, u64),
    stream_threshold_and_chunk_size: (u64, usize),
    content_disposition_allow_ranges: (&str, bool),
) -> std::io::Result<()> {
    let opts = ServeOptions {
        encoding_order,
        compress_sizes: min_max_compress_thresholds,
        content_disposition: content_disposition_allow_ranges.0,
        allow_ranges: content_disposition_allow_ranges.1,
        close_on_error: false,
        disable_content_length: false,
    };
    let info = match lookup_response(lookup_async(path, file_cache).await, path, &opts) {
        Ok(info) => info,
        Err(response) => return send_prepared_async(session, *response).await,
    };
    let Some(plan) = prepare_async(session, &info, file_cache, &opts).await? else {
        return Ok(());
    };
    let bytes_to_send = plan.end - plan.start;
    if bytes_to_send == 0 {
        return send_plan_body(session, plan, Ok(Bytes::new()), &opts).await;
    }

    // Use the selected runtime's file I/O rather than mmap or blocking reads on
    // the thread driving other connections.
    let reader = open_plan(&plan).await;
    if bytes_to_send < stream_threshold(stream_threshold_and_chunk_size.0) {
        let body = read_small_body(reader, &plan).await;
        return send_plan_body(session, plan, body, &opts).await;
    }
    let reader = match reader {
        Ok(reader) => reader,
        Err(e) => return send_plan_body(session, plan, Err(e), &opts).await,
    };
    session.headers(&plan.headers)?;
    send_h2_file(
        session,
        plan.status,
        reader,
        bytes_to_send,
        stream_threshold_and_chunk_size.1,
        file_cache.inner.limits.send_idle_timeout,
    )
    .await
}

#[cfg(all(feature = "net-h3-server", target_os = "linux"))]
pub async fn serve_h3<S: H3Streaming>(
    session: &mut S,
    path: &Path,
    file_cache: &FileCache,
    encoding_order: &[EncodingType],
    min_max_compress_thresholds: (u64, u64),
    stream_threshold_and_chunk_size: (u64, usize),
    content_disposition_allow_ranges: (&str, bool),
) -> std::io::Result<()> {
    // HTTP/3 sends no Content-Length: only the stream's FIN ends the body.
    let opts = ServeOptions {
        encoding_order,
        compress_sizes: min_max_compress_thresholds,
        content_disposition: content_disposition_allow_ranges.0,
        allow_ranges: content_disposition_allow_ranges.1,
        close_on_error: false,
        disable_content_length: true,
    };
    let info = match lookup_response(lookup_async(path, file_cache).await, path, &opts) {
        Ok(info) => info,
        Err(response) => return send_prepared_async(session, *response).await,
    };
    let Some(plan) = prepare_async(session, &info, file_cache, &opts).await? else {
        return Ok(());
    };
    let bytes_to_send = plan.end - plan.start;
    if bytes_to_send == 0 {
        return send_plan_body(session, plan, Ok(Bytes::new()), &opts).await;
    }

    let reader = open_plan(&plan).await;
    if bytes_to_send < stream_threshold_and_chunk_size.0 {
        let body = read_small_body(reader, &plan).await;
        return send_plan_body(session, plan, body, &opts).await;
    }
    let mut reader = match reader {
        Ok(reader) => reader,
        Err(e) => return send_plan_body(session, plan, Err(e), &opts).await,
    };
    // The plan already holds Content-Range and Accept-Ranges: add nothing.
    session.status_code(plan.status).headers(&plan.headers)?;
    session.start_h3_streaming().await?;
    send_h3_body(
        session,
        &mut reader,
        bytes_to_send,
        stream_threshold_and_chunk_size.1,
    )
    .await
}

// Compression may fall back to identity when no sidecar exists and the file
// is outside the on-the-fly size limits. Preconditions must use that actual ETag.
fn available_file_encoding(
    file_info: &FileInfo,
    encoding: EncodingType,
    can_compress: bool,
) -> EncodingType {
    match encoding {
        EncodingType::Br { .. } if file_info.br_info.is_none() && !can_compress => {
            EncodingType::None
        }
        EncodingType::Gzip { .. } if file_info.gz_info.is_none() && !can_compress => {
            EncodingType::None
        }
        EncodingType::Zstd { .. } if file_info.zstd_info.is_none() && !can_compress => {
            EncodingType::None
        }
        other => other,
    }
}

// Called only after confirming that the file exists. Repeated field lines form
// one list. Invalid syntax fails closed, including a wildcard mixed with tags.
fn if_match_satisfied(headers: &HeaderMap, target: &str) -> bool {
    let mut value = Vec::new();
    for (index, header) in headers.get_all(header::IF_MATCH).iter().enumerate() {
        if index != 0 {
            value.push(b',');
        }
        value.extend_from_slice(header.as_bytes());
    }
    if !headers.contains_key(header::IF_MATCH) {
        return true;
    }
    let mut rest = value.trim_ascii();
    if rest == b"*" {
        return true;
    }
    let mut matched = false;
    while !rest.is_empty() {
        rest = rest.trim_ascii_start();
        // HTTP list syntax permits empty members.
        if let Some(tail) = rest.strip_prefix(b",") {
            rest = tail;
            continue;
        }
        if rest.is_empty() {
            break;
        }
        let weak = rest.starts_with(b"W/");
        if weak {
            rest = &rest[2..];
        }
        if !rest.starts_with(b"\"") {
            return false;
        }
        let Some(end) = rest[1..].iter().position(|&b| b == b'"').map(|i| i + 1) else {
            return false;
        };
        // Entity tags are opaque bytes, not quoted strings: commas and backslashes
        // inside them are literal. Spaces, controls and DEL are not valid etagc.
        if !rest[1..end]
            .iter()
            .all(|&b| b == 0x21 || (0x23..=0x7e).contains(&b) || b >= 0x80)
        {
            return false;
        }
        matched |= !weak && &rest[..=end] == target.as_bytes();
        rest = rest[end + 1..].trim_ascii_start();
        if !rest.is_empty() && !rest.starts_with(b",") {
            return false;
        }
    }
    matched
}

#[inline]
fn rep_etag(base: &str, enc: Option<&str>) -> String {
    if let Some(e) = enc {
        if base.starts_with('"') && base.ends_with('"') && base.len() >= 2 {
            let inner = &base[1..base.len() - 1];
            format!("\"{inner}-{e}\"")
        } else {
            format!("\"{base}-{e}\"")
        }
    } else {
        base.to_string()
    }
}

#[inline]
fn if_none_match_contains(header: &HeaderValue, target: &str) -> bool {
    let header_val_str = match header.to_str() {
        Ok(s) => s,
        Err(_) => return false,
    };
    if header_val_str.trim() == "*" {
        return true;
    }
    // Accept both strong and weak forms.
    // Split on commas, trim, and compare case-sensitively after normalizing weak prefix.
    let t_strong = target.trim();
    let t_weak = if t_strong.starts_with('\"') {
        // turn "abc" into W/"abc"
        let mut s = String::from("W/");
        s.push_str(t_strong);
        s
    } else {
        // already quoted via rep_etag; this branch should not happen
        format!("W/{}", t_strong)
    };

    header_val_str
        .split(',')
        .map(|s| s.trim())
        .any(|tag| tag == t_strong || tag == t_weak)
}

fn selected_file_version<'a>(
    info: &'a FileInfo,
    encoding: &EncodingType,
) -> Option<&'a FileVersion> {
    match encoding {
        EncodingType::None => Some(&info.original),
        EncodingType::Gzip { .. } => info.gz_info.as_ref(),
        EncodingType::Br { .. } => info.br_info.as_ref(),
        EncodingType::Zstd { .. } => info.zstd_info.as_ref(),
        EncodingType::NotAcceptable => None,
    }
}

fn digest_etag(digest: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut tag = String::with_capacity(73);
    tag.push_str("\"sha256-");
    for byte in digest {
        tag.push(char::from(HEX[usize::from(byte >> 4)]));
        tag.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    tag.push('"');
    tag
}

fn mime_for_path(path: &Path) -> Mime {
    if path
        .extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| extension.eq_ignore_ascii_case("ktx2"))
    {
        "image/ktx2"
            .parse()
            .unwrap_or(mime::APPLICATION_OCTET_STREAM)
    } else {
        mime_guess::from_path(path)
            .first()
            .unwrap_or(mime::APPLICATION_OCTET_STREAM)
    }
}

#[derive(Debug, PartialEq, Eq)]
enum ByteRange {
    // Malformed, unknown-unit and multipart ranges are ignored: send the full response.
    Ignored,
    Unsatisfiable,
    Satisfiable(Range<u64>),
}

fn parse_byte_range(header: &HeaderValue, total_size: u64) -> ByteRange {
    let Ok(value) = header.to_str() else {
        return ByteRange::Ignored;
    };
    let Some((unit, ranges)) = value.trim().split_once('=') else {
        return ByteRange::Ignored;
    };
    if !unit.eq_ignore_ascii_case("bytes") || ranges.contains(',') {
        return ByteRange::Ignored;
    }
    let Some((first, last)) = ranges.trim().split_once('-') else {
        return ByteRange::Ignored;
    };

    // Only decimal digits are valid. Saturate arbitrarily large numerals rather
    // than treating a malformed/overflowing end as an omitted end or suffix.
    fn number(value: &str) -> Option<u64> {
        if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        Some(value.parse().unwrap_or(u64::MAX))
    }

    if first.is_empty() {
        let Some(length) = number(last) else {
            return ByteRange::Ignored;
        };
        if length == 0 {
            return ByteRange::Unsatisfiable;
        }
        // A nonzero suffix of an empty representation is valid. Ignore it instead
        // of emitting an impossible Content-Range with an inclusive end of -1.
        if total_size == 0 {
            return ByteRange::Ignored;
        }
        return ByteRange::Satisfiable(total_size.saturating_sub(length)..total_size);
    }

    let Some(start) = number(first) else {
        return ByteRange::Ignored;
    };
    let end = if last.is_empty() {
        total_size
    } else {
        let Some(last) = number(last) else {
            return ByteRange::Ignored;
        };
        if last < start {
            return ByteRange::Ignored;
        }
        last.saturating_add(1).min(total_size)
    };
    if start >= total_size {
        return ByteRange::Unsatisfiable;
    }
    ByteRange::Satisfiable(start..end)
}

/// The dot-prefixed path segments [`safe_join`] serves: `.well-known` (RFC 8615).
pub const DEFAULT_ALLOWED_DOT_SEGMENTS: &[&str] = &[".well-known"];

/// How [`safe_join_with`] confines a request path.
#[derive(Clone, Copy, Debug)]
pub struct SafeJoinOptions<'a> {
    /// Dot-prefixed path segments to serve (compared ASCII case-insensitively);
    /// every other hidden file or directory is refused. Default:
    /// [`DEFAULT_ALLOWED_DOT_SEGMENTS`]. `&[]` refuses every hidden file.
    pub allowed_dot_segments: &'a [&'a str],
    /// Directories outside the root that symlinks inside it may point into,
    /// such as a deployment's shared `uploads` directory linked from its
    /// release (`public/uploads -> ../../shared/uploads`). A resolved path is
    /// accepted when it lies under the root or under one of these. Default:
    /// none, so every symlink that leaves the root is refused. Only list
    /// directories whose whole content may be served.
    pub extra_roots: &'a [&'a Path],
}

impl Default for SafeJoinOptions<'_> {
    fn default() -> Self {
        Self {
            allowed_dot_segments: DEFAULT_ALLOWED_DOT_SEGMENTS,
            extra_roots: &[],
        }
    }
}

/// Safely map a request path (e.g. from `Session::req_path()`) to a filesystem path
/// confined under `root`, or `None` if it would escape the root.
///
/// The input must already be percent-decoded. Hidden files and directories
/// (a segment starting with `.`, such as `.git` or `.env`) are refused, except
/// those in [`DEFAULT_ALLOWED_DOT_SEGMENTS`]; see [`safe_join_with`]. On
/// Windows, segments with a `:` (alternate data streams such as `x::$DATA`)
/// or ending in `.` or a space (which Windows strips) are refused too.
///
/// When the joined path exists, it is resolved, symlinks included, and refused
/// unless it stays under the resolved `root`: a symlink inside the root cannot
/// expose a file outside it ([`SafeJoinOptions::extra_roots`] allows chosen
/// directories). The resolved path is checked for hidden components again, so
/// a symlink, or a Windows short name such as `GIT~1`, cannot reach `.git`.
/// The resolved (canonical) path is returned, so the caller opens the path
/// that was checked; the MIME type and precompressed sidecars of a symlinked
/// file therefore follow its target. This touches the file system (a few
/// `stat`s), and a path that does not exist yet is returned unresolved. If
/// `root` itself cannot be resolved (some Windows drives cannot be
/// canonicalized), only the lexical checks apply and the joined path is
/// returned.
pub fn safe_join(root: &Path, req_path: &str) -> Option<PathBuf> {
    safe_join_with(root, req_path, &SafeJoinOptions::default())
}

/// Like [`safe_join`], but serve the dot-prefixed segments in `allowed_dot_segments`
/// (compared ASCII case-insensitively) instead of the default list. Pass `&[]`
/// to refuse every hidden file.
pub fn safe_join_allowing(
    root: &Path,
    req_path: &str,
    allowed_dot_segments: &[&str],
) -> Option<PathBuf> {
    safe_join_with(
        root,
        req_path,
        &SafeJoinOptions {
            allowed_dot_segments,
            ..SafeJoinOptions::default()
        },
    )
}

/// Like [`safe_join`], with the hidden segments it serves and the directories
/// outside `root` that symlinks may reach set by `options`.
pub fn safe_join_with(
    root: &Path,
    req_path: &str,
    options: &SafeJoinOptions<'_>,
) -> Option<PathBuf> {
    // Defensive: ignore any query/fragment if a raw target was passed in.
    let path = req_path.split(['?', '#']).next().unwrap_or("");

    let mut out = root.to_path_buf();
    let mut depth: usize = 0;

    for segment in path.split('/') {
        match segment {
            "" | "." => continue,
            ".." => {
                // Never allow climbing above the confinement root.
                depth = depth.checked_sub(1)?;
                out.pop();
            }
            seg => {
                if seg.contains('\0') {
                    return None;
                }
                if !servable_name(seg, options.allowed_dot_segments) {
                    return None;
                }
                // Windows drops a trailing dot or space: it could bypass an
                // extension or name check.
                #[cfg(windows)]
                if seg.ends_with('.') || seg.ends_with(' ') {
                    return None;
                }
                // Accept only a single "normal" path component; anything the OS would
                // treat as a root, prefix (e.g. `C:`), or separator is rejected.
                let mut comps = Path::new(seg).components();
                match (comps.next(), comps.next()) {
                    (Some(Component::Normal(c)), None) => {
                        out.push(c);
                        depth += 1;
                    }
                    _ => return None,
                }
            }
        }
    }

    confine(root, out, options)
}

// Whether a path component may be served: not hidden (unless allowed) and,
// on Windows, no `:`, which opens an alternate data stream (`name::$DATA`
// opens `name`).
fn servable_name(name: &str, allowed_dot_segments: &[&str]) -> bool {
    let hidden = name.starts_with('.')
        && !allowed_dot_segments
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(name));
    let data_stream = cfg!(windows) && name.contains(':');
    !hidden && !data_stream
}

// Whether `resolved` lies under `base` with only servable components below it.
// Checking the resolved names catches what the request did not spell out: a
// symlink to a hidden file, or a Windows 8.3 short name (`GIT~1` for `.git`).
fn confined_under(resolved: &Path, base: &Path, allowed_dot_segments: &[&str]) -> bool {
    let Ok(relative) = resolved.strip_prefix(base) else {
        return false;
    };
    relative.components().all(|component| match component {
        Component::Normal(name) => servable_name(&name.to_string_lossy(), allowed_dot_segments),
        _ => false,
    })
}

// Resolve `path` and refuse it unless it stays under the resolved `root` (or
// an extra root) without passing through a hidden directory. Returns the
// resolved path, so the caller opens what was checked rather than resolving
// the symlinks again.
fn confine(root: &Path, path: PathBuf, options: &SafeJoinOptions<'_>) -> Option<PathBuf> {
    let Ok(root) = std::fs::canonicalize(root) else {
        return Some(path);
    };
    match std::fs::canonicalize(&path) {
        Ok(resolved) => {
            let allowed = options.allowed_dot_segments;
            let inside = confined_under(&resolved, &root, allowed)
                || options.extra_roots.iter().any(|extra| {
                    // An extra root that cannot be resolved admits nothing.
                    std::fs::canonicalize(extra)
                        .is_ok_and(|extra| confined_under(&resolved, &extra, allowed))
                });
            inside.then_some(resolved)
        }
        // Nothing to serve there (the caller answers 404); a dangling symlink,
        // which could later point anywhere, is refused outright.
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ) =>
        {
            std::fs::symlink_metadata(&path).is_err().then_some(path)
        }
        // Unresolvable for another reason (a symlink loop, say): fail closed.
        Err(_) => None,
    }
}

// Formats that are compressed already: compressing them again on the fly
// costs CPU and saves (almost) nothing. Unknown types (octet-stream) are
// usually binary, often compressed, as well.
fn already_compressed(mime: &Mime) -> bool {
    if mime.suffix().is_some_and(|suffix| suffix.as_str() == "zip") {
        return true;
    }
    let essence = mime.essence_str();
    // WOFF fonts, and office documents, which are ZIP archives.
    if essence.starts_with("font/woff")
        || essence.starts_with("application/vnd.openxmlformats-officedocument.")
        || essence.starts_with("application/vnd.oasis.opendocument.")
    {
        return true;
    }
    matches!(
        essence,
        "application/octet-stream"
            | "application/zip"
            | "application/gzip"
            | "application/x-gzip"
            | "application/x-7z-compressed"
            | "application/x-rar-compressed"
            | "application/vnd.rar"
            | "application/zstd"
            | "application/x-zstd"
            | "application/x-brotli"
            | "application/x-bzip"
            | "application/x-bzip2"
            | "application/x-xz"
            | "application/x-lzip"
            | "application/x-lzma"
            | "application/x-compress"
            | "application/x-compressed"
            | "application/java-archive"
            | "application/vnd.android.package-archive"
            | "application/pdf"
            | "application/font-woff"
            | "application/x-font-woff"
    )
}

fn choose_encoding(accept: &HeaderValue, mime: &Mime, order: &[EncodingType]) -> EncodingType {
    let accept_str = match accept.to_str() {
        Ok(s) => s,
        Err(_) => return EncodingType::None,
    };

    let is_media = matches!(mime.type_(), mime::IMAGE | mime::AUDIO | mime::VIDEO);
    let is_svg = mime.type_() == mime::IMAGE
        && (mime.subtype() == mime::SVG || mime.suffix() == Some(mime::XML));

    // Media and an empty preference list still need identity negotiation.
    let order: &[EncodingType] = if is_media && !is_svg { &[] } else { order };

    #[derive(Copy, Clone)]
    struct Pref {
        q: f32,
    }

    let has_header = !accept_str.trim().is_empty();
    let mut prefs: std::collections::HashMap<String, Pref> = std::collections::HashMap::new();
    let mut star_q: Option<f32> = None;
    let mut identity_q: Option<f32> = None;

    for item in accept_str.split(',') {
        let item = item.trim();
        if item.is_empty() {
            continue;
        }
        let mut parts = item.split(';');
        let token_raw = parts.next().unwrap_or_default().trim();
        let token = token_raw.to_ascii_lowercase();
        let mut q: f32 = 1.0;

        for p in parts {
            let p = p.trim();
            if let Some(v) = p.strip_prefix("q=").or_else(|| p.strip_prefix("Q="))
                && let Ok(val) = v.trim().parse::<f32>()
            {
                q = val;
            }
        }

        match token.as_str() {
            "*" => star_q = Some(q),
            "identity" => identity_q = Some(q),
            _ => {
                prefs.insert(token, Pref { q });
            }
        }
    }

    // is encoding allowed (q>0)?
    let allowed = |name: &str| -> bool {
        let lname = name.to_ascii_lowercase();
        if lname == "identity" {
            // Identity is acceptable by default, except for an explicit exclusion
            // or *;q=0 without a more specific identity preference (RFC 9110 12.5.3).
            return identity_q.map_or(star_q != Some(0.0), |q| q > 0.0);
        }
        if let Some(pref) = prefs.get(&lname) {
            return pref.q > 0.0;
        }
        if let Some(q) = star_q {
            return q > 0.0;
        }
        // If the header is present and the encoding wasn't mentioned and no wildcard,
        // it's NOT acceptable. Only when no header at all => everything is acceptable.
        !has_header
    };

    for enc in order {
        let name = enc.as_str();
        if !name.is_empty() && allowed(name) {
            return enc.clone();
        }
        if name.is_empty() && allowed("identity") {
            // If `order` includes `None`, only pick it if identity is allowed.
            return EncodingType::None;
        }
    }

    // Fallback to identity if allowed
    if allowed("identity") {
        EncodingType::None
    } else {
        // If you have this variant; otherwise return None and let caller send 406.
        EncodingType::NotAcceptable
    }
}

pub fn encode_brotli<T: AsRef<[u8]>>(
    input: T,
    buffer_size: usize,
    q: u32,
    lgwin: u32,
) -> std::io::Result<Bytes> {
    let mut out = vec![];
    let mut encoder =
        brotli::CompressorReader::new(std::io::Cursor::new(input.as_ref()), buffer_size, q, lgwin);
    std::io::copy(&mut encoder, &mut out)?;
    Ok(Bytes::from(out))
}

pub fn encode_zstd<T: AsRef<[u8]>>(input: T, level: i32) -> std::io::Result<Bytes> {
    let mut out = vec![];
    zstd::stream::copy_encode(std::io::Cursor::new(input.as_ref()), &mut out, level)?;
    Ok(Bytes::from(out))
}

pub fn encode_gzip<T: AsRef<[u8]>>(input: T, level: u32) -> std::io::Result<Bytes> {
    use flate2::Compression;
    use flate2::write::GzEncoder;

    let mut out = vec![];
    let mut encoder = GzEncoder::new(&mut out, Compression::new(level));
    std::io::copy(&mut std::io::Cursor::new(input.as_ref()), &mut encoder)?;
    encoder.finish()?;
    Ok(Bytes::from(out))
}

// Use the selected runtime's file I/O rather than mmap on its networking thread.
#[cfg(any(
    feature = "net-h2-server",
    all(feature = "net-h3-server", target_os = "linux")
))]
struct AsyncFileReader {
    #[cfg(feature = "rt-tokio")]
    file: tokio::fs::File,
    #[cfg(all(not(feature = "rt-tokio"), feature = "rt-glommio", target_os = "linux"))]
    file: glommio::io::BufferedFile,
    #[cfg(all(not(feature = "rt-tokio"), feature = "rt-glommio", target_os = "linux"))]
    offset: u64,
    file_len: u64,
}

#[cfg(any(
    feature = "net-h2-server",
    all(feature = "net-h3-server", target_os = "linux")
))]
impl AsyncFileReader {
    // Open `start..end` of `path`. With `expected`, fail unless the opened file
    // is still that version, so its bytes match the ETag already chosen.
    async fn open(
        path: &Path,
        start: u64,
        end: u64,
        expected: Option<&FileStamp>,
    ) -> std::io::Result<Self> {
        if start > end {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "reversed file extent",
            ));
        }
        #[cfg(feature = "rt-tokio")]
        {
            use tokio::io::AsyncSeekExt;
            let mut file = tokio::fs::File::open(path).await?;
            let meta = file.metadata().await?;
            if let Some(expected) = expected {
                ensure_unchanged(&meta, expected, path)?;
            }
            let file_len = meta.len();
            Self::validate_extent(end, file_len)?;
            file.seek(std::io::SeekFrom::Start(start)).await?;
            Ok(Self { file, file_len })
        }
        #[cfg(all(not(feature = "rt-tokio"), feature = "rt-glommio", target_os = "linux"))]
        {
            let file = glommio::io::BufferedFile::open(path).await?;
            let file_len = file.file_size().await?;
            if let Some(expected) = expected {
                // Stat the path after opening it. A rename at any point before
                // the stat changes what the path names, so a replaced file fails
                // here instead of being sent under the old ETag.
                if file_len != expected.size {
                    return Err(file_changed(path));
                }
                ensure_unchanged(&std::fs::metadata(path)?, expected, path)?;
            }
            Self::validate_extent(end, file_len)?;
            Ok(Self {
                file,
                offset: start,
                file_len,
            })
        }
        #[cfg(not(any(feature = "rt-tokio", all(feature = "rt-glommio", target_os = "linux"))))]
        {
            let _ = (path, expected);
            Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "async file I/O requires an async runtime",
            ))
        }
    }

    fn validate_extent(end: u64, file_len: u64) -> std::io::Result<()> {
        if end > file_len {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "file is shorter than the selected response extent",
            ));
        }
        Ok(())
    }

    async fn read_exact_bytes(&mut self, size: usize) -> std::io::Result<Bytes> {
        #[cfg(feature = "rt-tokio")]
        {
            use tokio::io::AsyncReadExt;
            let mut bytes = vec![0; size];
            self.file.read_exact(&mut bytes).await?;
            Ok(Bytes::from(bytes))
        }
        #[cfg(all(not(feature = "rt-tokio"), feature = "rt-glommio", target_os = "linux"))]
        {
            let mut bytes = Vec::with_capacity(size);
            while bytes.len() < size {
                let chunk = self.file.read_at(self.offset, size - bytes.len()).await?;
                if chunk.is_empty() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "file ended during the response",
                    ));
                }
                self.offset += chunk.len() as u64;
                bytes.extend_from_slice(&chunk);
            }
            Ok(Bytes::from(bytes))
        }
        #[cfg(not(any(feature = "rt-tokio", all(feature = "rt-glommio", target_os = "linux"))))]
        {
            let _ = size;
            Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "async file I/O requires an async runtime",
            ))
        }
    }
}

// Read `remaining` bytes in chunks and hand each to `send`, flagging the last.
// A short file fails before the last chunk, so the body is never ended early.
#[cfg(any(
    feature = "net-h2-server",
    all(feature = "net-h3-server", target_os = "linux")
))]
async fn pump_file(
    reader: &mut AsyncFileReader,
    mut remaining: u64,
    chunk_size: usize,
    mut send: impl AsyncFnMut(Bytes, bool) -> std::io::Result<()>,
) -> std::io::Result<()> {
    let chunk_size = if chunk_size == 0 {
        64 * 1024
    } else {
        chunk_size as u64
    };
    while remaining > 0 {
        let size = remaining.min(chunk_size);
        let chunk = reader
            .read_exact_bytes(usize::try_from(size).map_err(std::io::Error::other)?)
            .await?;
        remaining -= size;
        send(chunk, remaining == 0).await?;

        #[cfg(feature = "rt-tokio")]
        tokio::task::yield_now().await;
        #[cfg(all(not(feature = "rt-tokio"), feature = "rt-glommio", target_os = "linux"))]
        glommio::yield_if_needed().await;
    }
    Ok(())
}

#[cfg(feature = "net-h2-server")]
pub async fn serve_h2_streaming<S: H2Streaming>(
    session: &mut S,
    status: http::StatusCode,
    file_path: &std::path::Path,
    start: u64,
    end: u64,
    chunk_size: usize,
) -> std::io::Result<()> {
    let file = AsyncFileReader::open(file_path, start, end, None).await?;
    let mut headers = HeaderMap::new();
    headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    if status == StatusCode::PARTIAL_CONTENT && start < end {
        headers.insert(
            header::CONTENT_RANGE,
            HeaderValue::from_str(&format!("bytes {}-{}/{}", start, end - 1, file.file_len))
                .map_err(std::io::Error::other)?,
        );
    }
    session.headers(&headers)?;
    send_h2_file(
        session,
        status,
        file,
        end - start,
        chunk_size,
        FileCache::DEFAULT_SEND_IDLE_TIMEOUT,
    )
    .await
}

#[cfg(feature = "net-h2-server")]
async fn send_h2_file<S: H2Streaming>(
    session: &mut S,
    status: StatusCode,
    mut file: AsyncFileReader,
    mut remaining: u64,
    chunk_size: usize,
    idle_timeout: Duration,
) -> std::io::Result<()> {
    let chunk_size = if chunk_size == 0 {
        64 * 1024
    } else {
        chunk_size
    };
    session.status_code(status);
    let mut stream = session.start_h2_streaming()?;
    let result = async {
        if remaining == 0 {
            return stream.send_data(Bytes::new(), true);
        }
        while remaining > 0 {
            let wanted = remaining.min(chunk_size as u64) as usize;
            // Reserve and read only one chunk at a time. A slow peer must not
            // cause a whole file to be read or retained in the H2 send queue.
            stream.reserve_capacity(wanted);
            let mut cap = stream.capacity();
            if cap == 0 {
                // A peer that stopped reading (such as a paused video) grants
                // no window; give up on the stream only after a long idle time.
                #[cfg(feature = "rt-tokio")]
                {
                    cap = tokio::time::timeout(idle_timeout, stream.next_capacity())
                        .await
                        .map_err(|_| {
                            std::io::Error::new(
                                std::io::ErrorKind::TimedOut,
                                "H2 send capacity timed out",
                            )
                        })??;
                }
                #[cfg(all(not(feature = "rt-tokio"), feature = "rt-glommio", target_os = "linux"))]
                {
                    cap = glommio::timer::timeout(idle_timeout, async {
                        stream
                            .next_capacity()
                            .await
                            .map_err(glommio::GlommioError::IoError)
                    })
                    .await?;
                }
                if cap == 0 {
                    continue;
                }
            }
            let to_send = cap.min(wanted);
            let bytes = file.read_exact_bytes(to_send).await?;
            remaining -= to_send as u64;
            stream.send_data(bytes, remaining == 0)?;

            #[cfg(feature = "rt-tokio")]
            tokio::task::yield_now().await;
            #[cfg(all(not(feature = "rt-tokio"), feature = "rt-glommio", target_os = "linux"))]
            glommio::yield_if_needed().await;
        }
        Ok(())
    }
    .await;
    if result.is_err() {
        // Never send END_STREAM on an incomplete file, including truncation
        // after headers. Fail this stream without closing unrelated requests.
        stream.send_reset(h2::Reason::INTERNAL_ERROR.into());
    }
    result
}

// Send `len` bytes of an open file as the H3 body, after the head was sent.
// H3 sends no Content-Length, so only the FIN marks a complete body: a short
// read returns an error before the last chunk, and the session then resets the
// stream instead of finishing it.
#[cfg(all(feature = "net-h3-server", target_os = "linux"))]
async fn send_h3_body<S: H3Streaming>(
    session: &mut S,
    reader: &mut AsyncFileReader,
    len: u64,
    chunk_size: usize,
) -> std::io::Result<()> {
    if len == 0 {
        return session.send_h3_data(Bytes::new(), true).await;
    }
    pump_file(reader, len, chunk_size, async |chunk: Bytes, last: bool| {
        session.send_h3_data(chunk, last).await
    })
    .await
}

#[cfg(all(feature = "net-h3-server", target_os = "linux"))]
pub async fn serve_h3_streaming<S: H3Streaming>(
    session: &mut S,
    status: http::StatusCode,
    file_path: &std::path::Path,
    start: u64,
    end: u64,
    chunk_size: usize,
) -> std::io::Result<()> {
    // Fail unless the file still holds the whole extent. Clamping it would end
    // a short body with a clean FIN, which a client takes as complete.
    let mut reader = AsyncFileReader::open(file_path, start, end, None).await?;
    let mut headers = HeaderMap::new();
    headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    if status == StatusCode::PARTIAL_CONTENT && start < end {
        headers.insert(
            header::CONTENT_RANGE,
            HeaderValue::from_str(&format!("bytes {}-{}/{}", start, end - 1, reader.file_len))
                .map_err(std::io::Error::other)?,
        );
    }
    session.status_code(status).headers(&headers)?;
    session.start_h3_streaming().await?;
    send_h3_body(session, &mut reader, end - start, chunk_size).await
}

#[cfg(test)]
#[path = "../../../tests/unit/network/http/file_tests.rs"]
mod tests;

#[cfg(all(test, feature = "net-h2-server"))]
#[path = "../../../tests/unit/network/http/file_range_tests.rs"]
mod range_tests;
