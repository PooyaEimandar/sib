use super::*;
use sha2::{Digest, Sha256};
use std::fs::{File, FileTimes};

fn set_modified(path: &std::path::Path, modified: SystemTime) {
    File::options()
        .write(true)
        .open(path)
        .unwrap()
        .set_times(FileTimes::new().set_modified(modified))
        .unwrap();
}

// The modification time to give a same-size rewrite that must get a new ETag.
// Unix also compares inode and change time, so it can keep the old time and
// prove those are checked. Elsewhere size and mtime are the whole cache key.
fn rewrite_time(previous: SystemTime) -> SystemTime {
    if cfg!(unix) {
        previous
    } else {
        previous + Duration::from_secs(1)
    }
}

fn expected_tag(bytes: &[u8], encoding: &str) -> String {
    let suffix = if encoding.is_empty() {
        String::new()
    } else {
        format!("-{encoding}")
    };
    let digest: String = Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("\"sha256-{digest}{suffix}\"")
}

#[tokio::test(flavor = "current_thread")]
async fn etags_hash_the_selected_bytes_including_empty_and_compressed_files() {
    let fixture = Fixture::new();
    for &protocol in PROTOCOLS {
        for file in ["plain.txt", "asset.txt", "empty.txt"] {
            for encoding in ["", "gzip", "br", "zstd"] {
                let mut headers = HeaderMap::new();
                if !encoding.is_empty() {
                    headers.insert(
                        header::ACCEPT_ENCODING,
                        HeaderValue::from_str(encoding).unwrap(),
                    );
                }
                let r =
                    response(&fixture, protocol, file, Method::GET, headers.clone(), true).await;
                assert_eq!(r.status, StatusCode::OK);
                let actual_encoding = r
                    .headers
                    .get(header::CONTENT_ENCODING)
                    .map_or("", |h| h.to_str().unwrap());
                assert_eq!(
                    r.headers[header::ETAG],
                    expected_tag(&r.body, actual_encoding),
                    "{protocol:?}: {file} / {encoding}"
                );
                let head = response(
                    &fixture,
                    protocol,
                    file,
                    Method::HEAD,
                    headers.clone(),
                    true,
                )
                .await;
                assert_eq!(head.headers[header::ETAG], r.headers[header::ETAG]);
                assert!(head.body.is_empty());
                headers.insert(header::IF_NONE_MATCH, r.headers[header::ETAG].clone());
                let unchanged =
                    response(&fixture, protocol, file, Method::GET, headers, true).await;
                assert_eq!(unchanged.status, StatusCode::NOT_MODIFIED);
                assert!(unchanged.body.is_empty());
            }
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn etags_change_for_same_size_rewrites_with_equal_earlier_or_subsecond_mtime() {
    for &protocol in PROTOCOLS {
        for offset in [
            // Without inode and change time, size and mtime are the cache key.
            #[cfg(unix)]
            Duration::ZERO,
            Duration::from_nanos(100),
            Duration::from_secs(1),
        ] {
            let fixture = Fixture::new();
            let path = fixture.root.join("plain.txt");
            let initial_time = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_001);
            set_modified(&path, initial_time);
            let original = response(
                &fixture,
                protocol,
                "plain.txt",
                Method::GET,
                HeaderMap::new(),
                true,
            )
            .await;
            std::fs::write(&path, b"abcdefghij").unwrap();
            let updated_time = if offset == Duration::from_secs(1) {
                initial_time - offset
            } else {
                initial_time + offset
            };
            set_modified(&path, updated_time);
            let mut headers = HeaderMap::new();
            headers.insert(
                header::IF_NONE_MATCH,
                original.headers[header::ETAG].clone(),
            );
            let changed =
                response(&fixture, protocol, "plain.txt", Method::GET, headers, true).await;
            assert_eq!(changed.status, StatusCode::OK, "{protocol:?}: {offset:?}");
            assert_eq!(changed.body, b"abcdefghij");
            assert_ne!(
                changed.headers[header::ETAG],
                original.headers[header::ETAG]
            );
            let mut headers = range_headers("bytes=0-2");
            headers.insert(header::IF_MATCH, original.headers[header::ETAG].clone());
            let stale = response(&fixture, protocol, "plain.txt", Method::GET, headers, true).await;
            assert_eq!(stale.status, StatusCode::PRECONDITION_FAILED);
            assert!(stale.body.is_empty());
            fixture.cache.clear();
            let fresh = response(
                &fixture,
                protocol,
                "plain.txt",
                Method::GET,
                HeaderMap::new(),
                true,
            )
            .await;
            assert_eq!(fresh.headers[header::ETAG], changed.headers[header::ETAG]);
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn etags_survive_metadata_only_changes_and_refresh_replacements_and_sizes() {
    for &protocol in PROTOCOLS {
        let fixture = Fixture::new();
        let path = fixture.root.join("plain.txt");
        let initial_time = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        set_modified(&path, initial_time);
        let original = response(
            &fixture,
            protocol,
            "plain.txt",
            Method::GET,
            HeaderMap::new(),
            true,
        )
        .await;
        set_modified(&path, initial_time + Duration::from_secs(2));
        let touched = response(
            &fixture,
            protocol,
            "plain.txt",
            Method::GET,
            HeaderMap::new(),
            true,
        )
        .await;
        assert_eq!(
            original.headers[header::ETAG],
            touched.headers[header::ETAG]
        );
        let replacement = fixture.root.join("replacement.txt");
        std::fs::write(&replacement, b"abcdefghij").unwrap();
        set_modified(
            &replacement,
            rewrite_time(initial_time + Duration::from_secs(2)),
        );
        std::fs::remove_file(&path).unwrap();
        std::fs::rename(replacement, &path).unwrap();
        let replaced = response(
            &fixture,
            protocol,
            "plain.txt",
            Method::GET,
            HeaderMap::new(),
            true,
        )
        .await;
        assert_eq!(replaced.body, b"abcdefghij");
        assert_ne!(
            replaced.headers[header::ETAG],
            original.headers[header::ETAG]
        );
        std::fs::write(&path, b"size changed").unwrap();
        set_modified(&path, initial_time + Duration::from_secs(2));
        let resized = response(
            &fixture,
            protocol,
            "plain.txt",
            Method::GET,
            HeaderMap::new(),
            true,
        )
        .await;
        assert_eq!(resized.body, b"size changed");
        assert_ne!(
            resized.headers[header::ETAG],
            replaced.headers[header::ETAG]
        );
    }
}

#[tokio::test(flavor = "current_thread")]
async fn sidecar_rewrites_are_detected_without_changing_the_source_file() {
    for &protocol in PROTOCOLS {
        for (encoding, directory, extension, bytes) in [
            (
                "gzip",
                "gz",
                "gz",
                super::super::encode_gzip(b"abcdefghij", 1).unwrap(),
            ),
            (
                "br",
                "br",
                "br",
                super::super::encode_brotli(b"abcdefghij", 4096, 1, 22).unwrap(),
            ),
            (
                "zstd",
                "zstd",
                "zstd",
                super::super::encode_zstd(b"abcdefghij", 1).unwrap(),
            ),
        ] {
            let fixture = Fixture::new();
            let path = fixture
                .root
                .join(directory)
                .join(format!("asset.txt.{extension}"));
            let modified = std::fs::metadata(&path).unwrap().modified().unwrap();
            let mut headers = HeaderMap::new();
            headers.insert(header::ACCEPT_ENCODING, HeaderValue::from_static(encoding));
            let original = response(
                &fixture,
                protocol,
                "asset.txt",
                Method::GET,
                headers.clone(),
                true,
            )
            .await;
            assert_eq!(original.body.len(), bytes.len());
            std::fs::write(&path, &bytes).unwrap();
            set_modified(&path, rewrite_time(modified));
            headers.insert(
                header::IF_NONE_MATCH,
                original.headers[header::ETAG].clone(),
            );
            let changed = response(
                &fixture,
                protocol,
                "asset.txt",
                Method::GET,
                headers.clone(),
                true,
            )
            .await;
            assert_eq!(changed.status, StatusCode::OK);
            assert_eq!(changed.body, bytes);
            assert_ne!(
                changed.headers[header::ETAG],
                original.headers[header::ETAG]
            );
            headers.remove(header::IF_NONE_MATCH);
            headers.insert(header::IF_MATCH, original.headers[header::ETAG].clone());
            let stale = response(
                &fixture,
                protocol,
                "asset.txt",
                Method::GET,
                headers.clone(),
                true,
            )
            .await;
            assert_eq!(stale.status, StatusCode::PRECONDITION_FAILED);
            headers.remove(header::IF_MATCH);
            std::fs::remove_file(&path).unwrap();
            let removed = response(
                &fixture,
                protocol,
                "asset.txt",
                Method::GET,
                headers.clone(),
                true,
            )
            .await;
            assert_eq!(removed.status, StatusCode::OK);
            assert_eq!(removed.body, original.body); // Dynamic encoding of the unchanged source.
            std::fs::write(&path, &bytes).unwrap();
            let added = response(&fixture, protocol, "asset.txt", Method::GET, headers, true).await;
            assert_eq!(added.status, StatusCode::OK);
            assert_eq!(added.body, bytes);
            assert_eq!(added.headers[header::ETAG], changed.headers[header::ETAG]);
        }
    }
}

// Words repeated at irregular distances: unlike one phrase repeated, each
// encoder finds different matches at different effort settings.
fn varied_text(len: usize) -> Vec<u8> {
    const WORDS: [&str; 16] = [
        "asset", "texture", "shader", "mesh", "audio", "level", "sprite", "font", "script",
        "config", "bundle", "atlas", "vertex", "pixel", "frame", "scene",
    ];
    let mut state = 0x2545_f491_4f6c_dd1d_u64;
    let mut text = Vec::with_capacity(len + 8);
    while text.len() < len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        text.extend_from_slice(WORDS[(state % 16) as usize].as_bytes());
        text.push(if state & 0x100 == 0 { b' ' } else { b'\n' });
    }
    text.truncate(len);
    text
}

fn encode(input: &[u8], encoding: &EncodingType) -> Vec<u8> {
    match *encoding {
        EncodingType::Gzip { level } => super::super::encode_gzip(input, level),
        EncodingType::Br {
            buffer_size,
            quality,
            lgwindow,
        } => super::super::encode_brotli(input, buffer_size, quality, lgwindow),
        EncodingType::Zstd { level } => super::super::encode_zstd(input, level),
        _ => unreachable!("not a compressed encoding"),
    }
    .unwrap()
    .to_vec()
}

#[tokio::test(flavor = "current_thread")]
async fn dynamic_compression_etags_follow_output_when_settings_change() {
    let source = varied_text(32 * 1024);
    for &protocol in PROTOCOLS {
        let fixture = Fixture::new();
        std::fs::write(fixture.root.join("plain.txt"), &source).unwrap();
        for (encoding, low, high) in [
            (
                "gzip",
                EncodingType::Gzip { level: 1 },
                EncodingType::Gzip { level: 9 },
            ),
            (
                "br",
                EncodingType::Br {
                    buffer_size: 4096,
                    quality: 1,
                    lgwindow: 22,
                },
                EncodingType::Br {
                    buffer_size: 4096,
                    quality: 9,
                    lgwindow: 22,
                },
            ),
            (
                "zstd",
                EncodingType::Zstd { level: 1 },
                EncodingType::Zstd { level: 19 },
            ),
        ] {
            // Otherwise the test cannot tell a stale cached output from a fresh one.
            assert_ne!(
                encode(&source, &low),
                encode(&source, &high),
                "fixture must produce distinct {encoding} outputs"
            );
            let mut headers = HeaderMap::new();
            headers.insert(header::ACCEPT_ENCODING, HeaderValue::from_static(encoding));
            let first = response_with_encodings(
                &fixture,
                protocol,
                "plain.txt",
                Method::GET,
                headers.clone(),
                true,
                std::slice::from_ref(&low),
            )
            .await;
            let second = response_with_encodings(
                &fixture,
                protocol,
                "plain.txt",
                Method::GET,
                headers.clone(),
                true,
                std::slice::from_ref(&high),
            )
            .await;
            assert_eq!(first.status, StatusCode::OK);
            assert_eq!(second.status, StatusCode::OK);
            // The cached output of one setting never answers for another.
            assert_eq!(
                first.body,
                encode(&source, &low),
                "{protocol:?}: {encoding}"
            );
            assert_eq!(
                second.body,
                encode(&source, &high),
                "{protocol:?}: {encoding}"
            );
            assert_eq!(
                first.headers[header::ETAG],
                expected_tag(&first.body, encoding)
            );
            assert_eq!(
                second.headers[header::ETAG],
                expected_tag(&second.body, encoding)
            );
            assert_ne!(first.headers[header::ETAG], second.headers[header::ETAG]);
            headers.insert(header::IF_MATCH, first.headers[header::ETAG].clone());
            let stale = response_with_encodings(
                &fixture,
                protocol,
                "plain.txt",
                Method::GET,
                headers.clone(),
                true,
                std::slice::from_ref(&high),
            )
            .await;
            assert_eq!(stale.status, StatusCode::PRECONDITION_FAILED);
            headers.remove(header::IF_MATCH);
            headers.insert(header::IF_NONE_MATCH, first.headers[header::ETAG].clone());
            let changed = response_with_encodings(
                &fixture,
                protocol,
                "plain.txt",
                Method::GET,
                headers,
                true,
                &[high],
            )
            .await;
            assert_eq!(changed.status, StatusCode::OK);
            assert_eq!(changed.body, second.body);
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn validation_errors_do_not_reuse_a_cached_success_or_validator() {
    for &protocol in PROTOCOLS {
        let fixture = Fixture::new();
        let path = fixture.root.join("plain.txt");
        let original = response(
            &fixture,
            protocol,
            "plain.txt",
            Method::GET,
            HeaderMap::new(),
            true,
        )
        .await;
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            header::IF_NONE_MATCH,
            original.headers[header::ETAG].clone(),
        );
        let failed = response(&fixture, protocol, "plain.txt", Method::GET, headers, true).await;
        // A directory is no file to serve: 404, not a server error.
        assert_eq!(failed.status, StatusCode::NOT_FOUND);
        assert!(failed.body.is_empty());
        assert!(!failed.headers.contains_key(header::ETAG));
    }
}

fn gzip_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(header::ACCEPT_ENCODING, HeaderValue::from_static("gzip"));
    headers
}

#[tokio::test(flavor = "current_thread")]
async fn dynamic_compression_is_cached_and_validators_need_no_compression() {
    for &protocol in PROTOCOLS {
        // A zero budget keeps only validators: bodies must be compressed again.
        for budget in [FileCache::DEFAULT_MAX_COMPRESSED_BYTES, 0] {
            let mut fixture = Fixture::new();
            fixture.cache = FileCache::new().with_max_compressed_bytes(budget);
            let context = format!("{protocol:?}, budget {budget}");
            let headers = gzip_headers();
            let first = response(
                &fixture,
                protocol,
                "plain.txt",
                Method::GET,
                headers.clone(),
                true,
            )
            .await;
            assert_eq!(first.headers[header::CONTENT_ENCODING], "gzip", "{context}");
            assert_eq!(fixture.cache.compression_count(), 1, "{context}");

            let head = response(
                &fixture,
                protocol,
                "plain.txt",
                Method::HEAD,
                headers.clone(),
                true,
            )
            .await;
            assert_eq!(head.status, StatusCode::OK);
            assert_eq!(head.headers[header::ETAG], first.headers[header::ETAG]);
            assert_eq!(
                head.headers[header::CONTENT_LENGTH],
                first.body.len().to_string()
            );
            let mut revalidate = headers.clone();
            revalidate.insert(header::IF_NONE_MATCH, first.headers[header::ETAG].clone());
            let unchanged = response(
                &fixture,
                protocol,
                "plain.txt",
                Method::GET,
                revalidate,
                true,
            )
            .await;
            assert_eq!(unchanged.status, StatusCode::NOT_MODIFIED);
            let mut stale = headers.clone();
            stale.insert(header::IF_MATCH, HeaderValue::from_static("\"old\""));
            let failed = response(&fixture, protocol, "plain.txt", Method::GET, stale, true).await;
            assert_eq!(failed.status, StatusCode::PRECONDITION_FAILED);
            assert_eq!(
                fixture.cache.compression_count(),
                1,
                "{context}: HEAD and preconditions must use the cached validator"
            );

            let again = response(
                &fixture,
                protocol,
                "plain.txt",
                Method::GET,
                headers.clone(),
                true,
            )
            .await;
            assert_eq!(again.body, first.body);
            assert_eq!(again.headers[header::ETAG], first.headers[header::ETAG]);
            let compressions = if budget == 0 { 2 } else { 1 };
            assert_eq!(fixture.cache.compression_count(), compressions, "{context}");

            // A new version of the source is compressed again.
            let path = fixture.root.join("plain.txt");
            std::fs::write(&path, b"abcdefghij").unwrap();
            set_modified(
                &path,
                SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000),
            );
            let changed =
                response(&fixture, protocol, "plain.txt", Method::GET, headers, true).await;
            assert_eq!(
                changed.body,
                super::super::encode_gzip(b"abcdefghij", 1).unwrap()
            );
            assert_ne!(changed.headers[header::ETAG], first.headers[header::ETAG]);
            assert_eq!(
                fixture.cache.compression_count(),
                compressions + 1,
                "{context}"
            );
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn busy_compression_slots_send_the_identity_representation() {
    for &protocol in PROTOCOLS {
        let mut fixture = Fixture::new();
        fixture.cache = FileCache::new().with_max_concurrent_compressions(1);
        let original = response(
            &fixture,
            protocol,
            "plain.txt",
            Method::GET,
            HeaderMap::new(),
            true,
        )
        .await;
        let permit = fixture.cache.inner.compression_permit().unwrap();
        let busy = response(
            &fixture,
            protocol,
            "plain.txt",
            Method::GET,
            gzip_headers(),
            true,
        )
        .await;
        assert_eq!(busy.status, StatusCode::OK);
        assert!(!busy.headers.contains_key(header::CONTENT_ENCODING));
        assert_eq!(busy.headers[header::ETAG], original.headers[header::ETAG]);
        assert_eq!(busy.body, b"0123456789");
        assert_eq!(fixture.cache.compression_count(), 0);
        drop(permit);
        let compressed = response(
            &fixture,
            protocol,
            "plain.txt",
            Method::GET,
            gzip_headers(),
            true,
        )
        .await;
        assert_eq!(compressed.headers[header::CONTENT_ENCODING], "gzip");
        assert_eq!(fixture.cache.compression_count(), 1);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn busy_compression_slots_never_answer_for_an_unselected_representation() {
    for &protocol in PROTOCOLS {
        let mut fixture = Fixture::new();
        // Keep only validators, so a later GET must compress again for the body.
        fixture.cache = FileCache::new()
            .with_max_concurrent_compressions(1)
            .with_max_compressed_bytes(0);
        let compressed = response(
            &fixture,
            protocol,
            "plain.txt",
            Method::GET,
            gzip_headers(),
            true,
        )
        .await;
        let tag = compressed.headers[header::ETAG].clone();
        let permit = fixture.cache.inner.compression_permit().unwrap();

        // Identity is refused: neither the uncompressed file nor a 406.
        for accept in ["gzip, identity;q=0", "*;q=0, gzip"] {
            let mut headers = HeaderMap::new();
            headers.insert(header::ACCEPT_ENCODING, HeaderValue::from_static(accept));
            let r = response(&fixture, protocol, "plain.txt", Method::GET, headers, true).await;
            assert_eq!(
                r.status,
                StatusCode::SERVICE_UNAVAILABLE,
                "{protocol:?}: {accept}"
            );
            assert_eq!(r.headers[header::RETRY_AFTER], "1");
            assert!(!r.headers.contains_key(header::ETAG));
            assert!(r.body.is_empty());
        }
        // If-Match names the compressed representation: not a 412 for identity.
        let mut headers = gzip_headers();
        headers.insert(header::IF_MATCH, tag.clone());
        let r = response(
            &fixture,
            protocol,
            "plain.txt",
            Method::GET,
            headers.clone(),
            true,
        )
        .await;
        assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE, "{protocol:?}");
        // HEAD needs only the cached validator, so it never waits for a slot.
        let head = response(&fixture, protocol, "plain.txt", Method::HEAD, headers, true).await;
        assert_eq!(head.status, StatusCode::OK);
        assert_eq!(head.headers[header::ETAG], tag);
        assert_eq!(fixture.cache.compression_count(), 1);

        drop(permit);
        let mut headers = gzip_headers();
        headers.insert(header::IF_MATCH, tag.clone());
        let r = response(&fixture, protocol, "plain.txt", Method::GET, headers, true).await;
        assert_eq!(r.status, StatusCode::OK);
        assert_eq!(r.body, compressed.body);
    }
}

#[cfg(unix)]
#[tokio::test(flavor = "current_thread")]
async fn spellings_of_one_file_share_its_hash() {
    for &protocol in PROTOCOLS {
        let fixture = Fixture::new();
        std::os::unix::fs::symlink("plain.txt", fixture.root.join("link.txt")).unwrap();
        let mut names = vec!["plain.txt", "link.txt", "./plain.txt"];
        // Case-insensitive file systems (macOS by default) name the file this way too.
        if fixture.root.join("PLAIN.TXT").exists() {
            names.extend(["PLAIN.TXT", "Plain.Txt"]);
        }
        let mut tags = Vec::new();
        for name in names {
            let r = response(
                &fixture,
                protocol,
                name,
                Method::GET,
                HeaderMap::new(),
                true,
            )
            .await;
            assert_eq!(r.status, StatusCode::OK, "{protocol:?}: {name}");
            assert_eq!(r.body, b"0123456789");
            tags.push(r.headers[header::ETAG].clone());
        }
        assert!(tags.windows(2).all(|pair| pair[0] == pair[1]));
        assert_eq!(fixture.cache.hash_count(), 1, "{protocol:?}");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn the_cache_keeps_a_bounded_number_of_paths_and_validators() {
    for &protocol in PROTOCOLS {
        let mut fixture = Fixture::new();
        fixture.cache = FileCache::new().with_max_entries(2);
        for _ in 0..2 {
            for file in [
                "asset.txt",
                "asset.wasm",
                "asset.pak",
                "plain.txt",
                "texture.ktx2",
                "empty.txt",
            ] {
                let r = response(&fixture, protocol, file, Method::GET, gzip_headers(), true).await;
                assert_eq!(r.status, StatusCode::OK, "{protocol:?}: {file}");
                assert!(fixture.cache.len() <= 2, "{protocol:?}: {file}");
                assert!(fixture.cache.inner.versions.len() <= 2);
                assert!(fixture.cache.inner.compressed.len() <= 2);
            }
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn files_over_the_hash_limit_get_a_metadata_etag_without_being_read() {
    for &protocol in PROTOCOLS {
        let mut fixture = Fixture::new();
        fixture.cache = FileCache::new().with_max_hashed_file_size(9);
        let path = fixture.root.join("plain.txt");
        let modified = SystemTime::UNIX_EPOCH + Duration::from_nanos(1_700_000_000_000_000_200);
        set_modified(&path, modified);
        let full = response(
            &fixture,
            protocol,
            "plain.txt",
            Method::GET,
            HeaderMap::new(),
            true,
        )
        .await;
        assert_eq!(full.headers[header::ETAG], "\"meta-a-6553f100.c8\"");
        assert_eq!(full.body, b"0123456789");
        let head = response(
            &fixture,
            protocol,
            "plain.txt",
            Method::HEAD,
            HeaderMap::new(),
            true,
        )
        .await;
        assert_eq!(head.headers[header::ETAG], full.headers[header::ETAG]);
        let range = response(
            &fixture,
            protocol,
            "plain.txt",
            Method::GET,
            range_headers("bytes=9-"),
            true,
        )
        .await;
        assert_eq!(range.status, StatusCode::PARTIAL_CONTENT);
        assert_eq!(range.headers[header::ETAG], full.headers[header::ETAG]);
        assert_eq!(range.body, b"9");
        let mut headers = HeaderMap::new();
        headers.insert(header::IF_NONE_MATCH, full.headers[header::ETAG].clone());
        let unchanged = response(&fixture, protocol, "plain.txt", Method::GET, headers, true).await;
        assert_eq!(unchanged.status, StatusCode::NOT_MODIFIED);
        assert_eq!(fixture.cache.hash_count(), 0, "{protocol:?}");

        set_modified(&path, modified + Duration::from_secs(1));
        let touched = response(
            &fixture,
            protocol,
            "plain.txt",
            Method::GET,
            HeaderMap::new(),
            true,
        )
        .await;
        assert_ne!(touched.headers[header::ETAG], full.headers[header::ETAG]);

        // At the limit the bytes are still hashed.
        let mut fixture = Fixture::new();
        fixture.cache = FileCache::new().with_max_hashed_file_size(10);
        let hashed = response(
            &fixture,
            protocol,
            "plain.txt",
            Method::GET,
            HeaderMap::new(),
            true,
        )
        .await;
        assert_eq!(
            hashed.headers[header::ETAG],
            expected_tag(b"0123456789", "")
        );
        assert_eq!(fixture.cache.hash_count(), 1);
    }
}

// An atomic rename between validation and the read must not send the new
// bytes under the old ETag.
#[cfg(unix)]
#[tokio::test(flavor = "current_thread")]
async fn a_file_replaced_after_validation_is_not_served_under_its_old_etag() {
    use super::super::{AsyncFileReader, Lookup, compress_file};
    let fixture = Fixture::new();
    let path = fixture.root.join("plain.txt");
    let Lookup::Found(info) = fixture.cache.inner.lookup(&path) else {
        panic!("plain.txt must validate");
    };
    let version = info.original.clone();
    let replacement = fixture.root.join("replacement.txt");
    std::fs::write(&replacement, b"abcdefghij").unwrap();
    set_modified(&replacement, version.stamp.modified);
    std::fs::rename(&replacement, &path).unwrap();

    let reader = AsyncFileReader::open(&version.path, 0, 10, Some(&version.stamp)).await;
    assert!(reader.is_err(), "the async reader opened the replacement");
    #[cfg(feature = "net-h1-server")]
    assert!(super::super::open_version(&version, 0).is_err());
    assert!(compress_file(&version, &EncodingType::Gzip { level: 1 }).is_err());
    // Without an expected version (the public streaming helpers) it still opens.
    assert!(
        AsyncFileReader::open(&version.path, 0, 10, None)
            .await
            .is_ok()
    );
}

// Nothing is staged before the file is open, so a failure to open it gets an
// error response without the success headers.
#[cfg(unix)]
#[tokio::test(flavor = "current_thread")]
async fn a_file_that_cannot_be_opened_gets_a_clean_error_response() {
    use std::os::unix::fs::PermissionsExt;
    for &protocol in PROTOCOLS {
        let mut fixture = Fixture::new();
        // Over the hash limit only serving opens the file; validation just stats it.
        fixture.cache = FileCache::new().with_max_hashed_file_size(1);
        let path = fixture.root.join("plain.txt");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
        if std::fs::File::open(&path).is_ok() {
            return; // Permissions do not apply to this user (root).
        }
        for range in ["bytes=2-4", "bytes=0-"] {
            let r = response(
                &fixture,
                protocol,
                "plain.txt",
                Method::GET,
                range_headers(range),
                true,
            )
            .await;
            assert_eq!(r.status, StatusCode::INTERNAL_SERVER_ERROR, "{protocol:?}");
            let lengths: Vec<_> = r.headers.get_all(header::CONTENT_LENGTH).iter().collect();
            assert_eq!(lengths, ["0"], "{protocol:?}");
            for name in [
                header::ETAG,
                header::CONTENT_RANGE,
                header::ACCEPT_RANGES,
                header::LAST_MODIFIED,
                header::CONTENT_TYPE,
            ] {
                assert!(!r.headers.contains_key(&name), "{protocol:?}: {name}");
            }
            assert!(r.body.is_empty());
        }
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    }
}
