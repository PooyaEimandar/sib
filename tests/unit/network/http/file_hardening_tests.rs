use super::*;
use std::fs::{File, FileTimes};

fn headers(pairs: &[(header::HeaderName, &str)]) -> HeaderMap {
    pairs
        .iter()
        .map(|(name, value)| (name.clone(), HeaderValue::from_str(value).unwrap()))
        .collect()
}

fn set_modified(path: &std::path::Path, modified: SystemTime) {
    File::options()
        .write(true)
        .open(path)
        .unwrap()
        .set_times(FileTimes::new().set_modified(modified))
        .unwrap();
}

fn http_date(time: SystemTime) -> String {
    httpdate::HttpDate::from(time).to_string()
}

/// A compressed response, from a sidecar or compressed on the fly, carries the
/// same representation headers as the identity one: an upload served as an
/// attachment must not render inline because the client accepts gzip.
#[tokio::test(flavor = "current_thread")]
async fn every_representation_carries_disposition_and_nosniff() {
    let mut fixture = Fixture::new();
    fixture.content_disposition = "attachment";
    for &protocol in PROTOCOLS {
        for (file, accept, encoding) in [
            ("plain.txt", None, None),
            // No sidecar: compressed on the fly.
            ("plain.txt", Some("gzip"), Some("gzip")),
            ("plain.txt", Some("zstd"), Some("zstd")),
            // A precompressed sidecar.
            ("asset.txt", Some("br"), Some("br")),
        ] {
            for method in [Method::GET, Method::HEAD] {
                let request = match accept {
                    Some(accept) => headers(&[(header::ACCEPT_ENCODING, accept)]),
                    None => HeaderMap::new(),
                };
                let r = response(&fixture, protocol, file, method.clone(), request, true).await;
                let what = format!("{protocol:?}: {method} {file} {accept:?}");
                assert_eq!(r.status, StatusCode::OK, "{what}");
                assert_eq!(
                    r.headers
                        .get(header::CONTENT_ENCODING)
                        .map(|h| h.to_str().unwrap()),
                    encoding,
                    "{what}"
                );
                assert_eq!(
                    r.headers[header::CONTENT_DISPOSITION],
                    "attachment",
                    "{what}"
                );
                assert_eq!(
                    r.headers[header::X_CONTENT_TYPE_OPTIONS],
                    "nosniff",
                    "{what}"
                );
                assert!(r.headers.contains_key(header::ETAG), "{what}");
                assert!(r.headers.contains_key(header::LAST_MODIFIED), "{what}");
                assert!(r.headers.contains_key(header::CONTENT_TYPE), "{what}");
            }
        }
        let r = response(
            &fixture,
            protocol,
            "plain.txt",
            Method::GET,
            range_headers("bytes=2-4"),
            true,
        )
        .await;
        assert_eq!(r.status, StatusCode::PARTIAL_CONTENT);
        assert_eq!(r.headers[header::CONTENT_DISPOSITION], "attachment");
        assert_eq!(r.headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn directories_and_missing_files_are_not_found() {
    let fixture = Fixture::new();
    std::fs::create_dir(fixture.root.join("folder")).unwrap();
    for &protocol in PROTOCOLS {
        for file in ["folder", "missing.txt", "plain.txt/below"] {
            let r = response(
                &fixture,
                protocol,
                file,
                Method::GET,
                HeaderMap::new(),
                true,
            )
            .await;
            assert_eq!(r.status, StatusCode::NOT_FOUND, "{protocol:?}: {file}");
            assert!(r.body.is_empty());
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn modification_date_preconditions_follow_rfc_9110() {
    let fixture = Fixture::new();
    // A sub-second part: HTTP-dates compare at one-second granularity.
    let modified = SystemTime::UNIX_EPOCH + Duration::from_millis(1_700_000_000_500);
    set_modified(&fixture.root.join("plain.txt"), modified);
    let date = http_date(modified);
    let before = http_date(modified - Duration::from_secs(1));
    let after = http_date(modified + Duration::from_secs(1));
    for &protocol in PROTOCOLS {
        let original = response(
            &fixture,
            protocol,
            "plain.txt",
            Method::GET,
            HeaderMap::new(),
            true,
        )
        .await;
        assert_eq!(original.headers[header::LAST_MODIFIED], date.as_str());
        let tag = original.headers[header::ETAG].to_str().unwrap().to_owned();
        for (method, conditions, status) in [
            // If-Modified-Since: only for GET and HEAD, without If-None-Match.
            (
                Method::GET,
                vec![(header::IF_MODIFIED_SINCE, date.as_str())],
                StatusCode::NOT_MODIFIED,
            ),
            (
                Method::HEAD,
                vec![(header::IF_MODIFIED_SINCE, after.as_str())],
                StatusCode::NOT_MODIFIED,
            ),
            (
                Method::GET,
                vec![(header::IF_MODIFIED_SINCE, before.as_str())],
                StatusCode::OK,
            ),
            (
                Method::GET,
                vec![(header::IF_MODIFIED_SINCE, "yesterday")],
                StatusCode::OK,
            ),
            (
                Method::GET,
                vec![
                    (header::IF_NONE_MATCH, "\"other\""),
                    (header::IF_MODIFIED_SINCE, date.as_str()),
                ],
                StatusCode::OK,
            ),
            // If-Unmodified-Since: only without If-Match.
            (
                Method::GET,
                vec![(header::IF_UNMODIFIED_SINCE, before.as_str())],
                StatusCode::PRECONDITION_FAILED,
            ),
            (
                Method::GET,
                vec![(header::IF_UNMODIFIED_SINCE, date.as_str())],
                StatusCode::OK,
            ),
            (
                Method::GET,
                vec![(header::IF_UNMODIFIED_SINCE, "not a date")],
                StatusCode::OK,
            ),
            (
                Method::GET,
                vec![
                    (header::IF_MATCH, tag.as_str()),
                    (header::IF_UNMODIFIED_SINCE, before.as_str()),
                ],
                StatusCode::OK,
            ),
            // A matching If-None-Match fails an unsafe method instead of 304.
            (
                Method::DELETE,
                vec![(header::IF_NONE_MATCH, tag.as_str())],
                StatusCode::PRECONDITION_FAILED,
            ),
        ] {
            let what = format!("{protocol:?}: {method} {conditions:?}");
            let r = response(
                &fixture,
                protocol,
                "plain.txt",
                method,
                headers(&conditions),
                true,
            )
            .await;
            assert_eq!(r.status, status, "{what}");
            if status == StatusCode::NOT_MODIFIED {
                assert_eq!(r.headers[header::ETAG], tag.as_str(), "{what}");
                assert!(r.body.is_empty(), "{what}");
            }
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn if_range_honours_a_range_only_for_the_current_representation() {
    let fixture = Fixture::new();
    let modified = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    set_modified(&fixture.root.join("plain.txt"), modified);
    for &protocol in PROTOCOLS {
        let original = response(
            &fixture,
            protocol,
            "plain.txt",
            Method::GET,
            HeaderMap::new(),
            true,
        )
        .await;
        let tag = original.headers[header::ETAG].to_str().unwrap().to_owned();
        let weak = format!("W/{tag}");
        let date = http_date(modified);
        let later = http_date(modified + Duration::from_secs(1));
        for (validator, partial) in [
            (tag.as_str(), true),
            (date.as_str(), true),
            (weak.as_str(), false),
            ("\"old-version\"", false),
            (later.as_str(), false),
            ("garbage", false),
        ] {
            let mut request = range_headers("bytes=2-4");
            request.insert(header::IF_RANGE, HeaderValue::from_str(validator).unwrap());
            let r = response(&fixture, protocol, "plain.txt", Method::GET, request, true).await;
            if partial {
                assert_eq!(
                    r.status,
                    StatusCode::PARTIAL_CONTENT,
                    "{protocol:?}: {validator}"
                );
                assert_eq!(r.headers[header::CONTENT_RANGE], "bytes 2-4/10");
                assert_eq!(r.body, b"234");
            } else {
                assert_eq!(r.status, StatusCode::OK, "{protocol:?}: {validator}");
                assert!(!r.headers.contains_key(header::CONTENT_RANGE));
                assert_eq!(r.body, b"0123456789");
            }
        }
    }
}

/// A Last-Modified date is a strong validator only once the file is at least
/// a second old (RFC 9110 section 13.1.5): a second write within the same
/// second keeps the same date.
#[test]
fn if_range_date_is_strong_only_a_second_after_the_modification() {
    let modified = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let date = HeaderValue::from_str(&http_date(modified)).unwrap();
    let etag = "\"tag\"";
    for (now, matches) in [
        (modified, false),
        (modified + Duration::from_millis(999), false),
        (modified + Duration::from_secs(1), true),
        (modified + Duration::from_secs(3600), true),
        // A modification time in the future (clock skew) is not trusted.
        (modified - Duration::from_secs(5), false),
    ] {
        assert_eq!(
            super::super::if_range_matches(&date, etag, modified, now),
            matches,
            "{now:?}"
        );
    }
    // Entity tags do not depend on the age of the file.
    let tag = HeaderValue::from_static("\"tag\"");
    assert!(super::super::if_range_matches(
        &tag, etag, modified, modified
    ));
}

#[tokio::test(flavor = "current_thread")]
async fn if_range_date_of_a_fresh_file_sends_the_whole_file() {
    let fixture = Fixture::new();
    // Modified "now" (slightly ahead, so the request surely runs within a second).
    let modified = SystemTime::now() + Duration::from_millis(200);
    set_modified(&fixture.root.join("plain.txt"), modified);
    for &protocol in PROTOCOLS {
        let mut request = range_headers("bytes=2-4");
        request.insert(
            header::IF_RANGE,
            HeaderValue::from_str(&http_date(modified)).unwrap(),
        );
        let r = response(&fixture, protocol, "plain.txt", Method::GET, request, true).await;
        assert_eq!(r.status, StatusCode::OK, "{protocol:?}");
        assert!(!r.headers.contains_key(header::CONTENT_RANGE));
        assert_eq!(r.body, b"0123456789");
    }
}

#[test]
fn stalled_h2_streams_are_reset_after_a_minute_by_default() {
    assert_eq!(
        FileCache::DEFAULT_SEND_IDLE_TIMEOUT,
        Duration::from_secs(60)
    );
}

#[tokio::test(flavor = "current_thread")]
async fn compressed_formats_are_not_compressed_again_on_the_fly() {
    let fixture = Fixture::new();
    let body = b"0123456789".repeat(100);
    for file in [
        "archive.zip",
        "archive.gz",
        "archive.7z",
        "document.pdf",
        "font.woff2",
        "blob.bin",
    ] {
        std::fs::write(fixture.root.join(file), &body).unwrap();
    }
    // A precompressed sidecar of such a file is still served.
    std::fs::write(fixture.root.join("bundle.zip"), &body).unwrap();
    std::fs::write(
        fixture.root.join("gz").join("bundle.zip.gz"),
        super::super::encode_gzip(&body, 1).unwrap(),
    )
    .unwrap();
    for &protocol in PROTOCOLS {
        for file in [
            "archive.zip",
            "archive.gz",
            "archive.7z",
            "document.pdf",
            "font.woff2",
            "blob.bin",
        ] {
            let r = response(
                &fixture,
                protocol,
                file,
                Method::GET,
                headers(&[(header::ACCEPT_ENCODING, "gzip, br, zstd")]),
                true,
            )
            .await;
            assert_eq!(r.status, StatusCode::OK, "{protocol:?}: {file}");
            assert!(
                !r.headers.contains_key(header::CONTENT_ENCODING),
                "{protocol:?}: {file}"
            );
            assert_eq!(r.body, body, "{protocol:?}: {file}");
        }
        let r = response(
            &fixture,
            protocol,
            "bundle.zip",
            Method::GET,
            headers(&[(header::ACCEPT_ENCODING, "gzip")]),
            true,
        )
        .await;
        assert_eq!(r.headers[header::CONTENT_ENCODING], "gzip", "{protocol:?}");
    }
    assert_eq!(fixture.cache.compression_count(), 0);
}

#[test]
fn safe_join_refuses_hidden_files_except_allowed_ones() {
    use super::super::{safe_join, safe_join_allowing};
    use std::path::{Path, PathBuf};
    let root = Path::new("/srv/www");
    for path in [
        "/.git/config",
        "/.env",
        "/a/.htpasswd",
        "/..hidden",
        "/.git",
    ] {
        assert_eq!(safe_join(root, path), None, "{path}");
    }
    assert_eq!(
        safe_join(root, "/.well-known/acme-challenge/token"),
        Some(PathBuf::from("/srv/www/.well-known/acme-challenge/token"))
    );
    assert_eq!(
        safe_join_allowing(root, "/.well-known/security.txt", &[]),
        None
    );
    assert_eq!(
        safe_join_allowing(root, "/.public/a.txt", &[".public"]),
        Some(PathBuf::from("/srv/www/.public/a.txt"))
    );
    // `.` and `..` segments are still resolved, not refused as hidden.
    assert_eq!(
        safe_join(root, "/a/./b/../c.txt"),
        Some(PathBuf::from("/srv/www/a/c.txt"))
    );
}

#[cfg(windows)]
#[test]
fn safe_join_refuses_windows_aliases() {
    use super::super::safe_join;
    let root = std::path::Path::new(r"C:\srv\www");
    for path in ["/x.php::$DATA", "/x.php.", "/x.php ", "/a:b"] {
        assert_eq!(safe_join(root, path), None, "{path}");
    }
}

#[cfg(unix)]
#[test]
fn safe_join_refuses_symlinks_that_leave_the_root() {
    use super::super::safe_join;
    use std::os::unix::fs::symlink;
    let fixture = Fixture::new();
    let root = fixture.root.join("public");
    let outside = fixture.root.join("private");
    std::fs::create_dir_all(root.join("sub")).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(root.join("index.html"), b"public").unwrap();
    std::fs::write(outside.join("secret.txt"), b"secret").unwrap();
    symlink(outside.join("secret.txt"), root.join("leak.txt")).unwrap();
    symlink(&outside, root.join("sub").join("leakdir")).unwrap();
    symlink(outside.join("missing.txt"), root.join("dangling.txt")).unwrap();
    symlink(root.join("index.html"), root.join("alias.html")).unwrap();

    assert_eq!(safe_join(&root, "/leak.txt"), None);
    assert_eq!(safe_join(&root, "/sub/leakdir/secret.txt"), None);
    assert_eq!(safe_join(&root, "/dangling.txt"), None);
    // Links that stay inside the root are fine, and resolve to the checked
    // (canonical) path; a path that does not exist yet stays unresolved.
    let canonical_root = std::fs::canonicalize(&root).unwrap();
    assert_eq!(
        safe_join(&root, "/alias.html"),
        Some(canonical_root.join("index.html"))
    );
    assert_eq!(
        safe_join(&root, "/index.html"),
        Some(canonical_root.join("index.html"))
    );
    assert_eq!(
        safe_join(&root, "/sub/new.txt"),
        Some(root.join("sub/new.txt"))
    );
    // A symlinked root itself is resolved too.
    let linked_root = fixture.root.join("linked");
    symlink(&root, &linked_root).unwrap();
    assert_eq!(
        safe_join(&linked_root, "/index.html"),
        Some(canonical_root.join("index.html"))
    );
    assert_eq!(safe_join(&linked_root, "/leak.txt"), None);
}

/// The path `safe_join` returns is the resolved one: swapping a directory of
/// the request for a symlink after the check cannot redirect the open.
#[cfg(unix)]
#[test]
fn safe_join_returns_the_path_it_checked() {
    use super::super::safe_join;
    use std::os::unix::fs::symlink;
    let fixture = Fixture::new();
    let root = fixture.root.join("public");
    std::fs::create_dir_all(root.join("real")).unwrap();
    std::fs::write(root.join("real").join("a.txt"), b"a").unwrap();
    symlink(root.join("real"), root.join("link")).unwrap();
    let joined = safe_join(&root, "/link/a.txt").unwrap();
    assert_eq!(
        joined,
        std::fs::canonicalize(&root).unwrap().join("real/a.txt")
    );
    for ancestor in joined.ancestors() {
        let is_link = std::fs::symlink_metadata(ancestor)
            .unwrap()
            .file_type()
            .is_symlink();
        assert!(!is_link, "{}", ancestor.display());
    }
}

/// A symlink with an innocent name cannot expose a hidden file of the root.
#[cfg(unix)]
#[test]
fn safe_join_refuses_symlinks_into_hidden_directories() {
    use super::super::{SafeJoinOptions, safe_join, safe_join_with};
    use std::os::unix::fs::symlink;
    let fixture = Fixture::new();
    let root = fixture.root.join("public");
    std::fs::create_dir_all(root.join(".git")).unwrap();
    std::fs::create_dir_all(root.join(".well-known")).unwrap();
    std::fs::write(root.join(".git").join("config"), b"secret").unwrap();
    std::fs::write(root.join(".well-known").join("security.txt"), b"ok").unwrap();
    symlink(root.join(".git").join("config"), root.join("config.txt")).unwrap();
    symlink(root.join(".git"), root.join("repo")).unwrap();
    symlink(
        root.join(".well-known").join("security.txt"),
        root.join("security.txt"),
    )
    .unwrap();

    assert_eq!(safe_join(&root, "/config.txt"), None);
    assert_eq!(safe_join(&root, "/repo/config"), None);
    let canonical_root = std::fs::canonicalize(&root).unwrap();
    assert_eq!(
        safe_join(&root, "/security.txt"),
        Some(canonical_root.join(".well-known/security.txt"))
    );
    let strict = SafeJoinOptions {
        allowed_dot_segments: &[],
        ..SafeJoinOptions::default()
    };
    assert_eq!(safe_join_with(&root, "/security.txt", &strict), None);
}

/// A deployment that links a shared directory into its release can allow
/// that directory explicitly; the default stays strict.
#[cfg(unix)]
#[test]
fn safe_join_follows_symlinks_into_extra_roots_only() {
    use super::super::{SafeJoinOptions, safe_join, safe_join_with};
    use std::os::unix::fs::symlink;
    let fixture = Fixture::new();
    let release = fixture.root.join("releases").join("42");
    let root = release.join("public");
    let shared = fixture.root.join("shared").join("uploads");
    let private = fixture.root.join("private");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir_all(shared.join(".cache")).unwrap();
    std::fs::create_dir_all(&private).unwrap();
    std::fs::write(shared.join("photo.jpg"), b"photo").unwrap();
    std::fs::write(shared.join(".cache").join("x"), b"hidden").unwrap();
    std::fs::write(private.join("secret.txt"), b"secret").unwrap();
    symlink("../../../shared/uploads", root.join("uploads")).unwrap();
    symlink(&private, root.join("private")).unwrap();

    // Strict by default.
    assert_eq!(safe_join(&root, "/uploads/photo.jpg"), None);

    let extra = [shared.as_path()];
    let options = SafeJoinOptions {
        extra_roots: &extra,
        ..SafeJoinOptions::default()
    };
    assert_eq!(
        safe_join_with(&root, "/uploads/photo.jpg", &options),
        Some(std::fs::canonicalize(shared.join("photo.jpg")).unwrap())
    );
    // Only the listed directories: other links still leave the root.
    assert_eq!(safe_join_with(&root, "/private/secret.txt", &options), None);
    // Hidden files under an extra root stay hidden.
    assert_eq!(safe_join_with(&root, "/uploads/.cache/x", &options), None);
    // An extra root that does not exist admits nothing.
    let missing = fixture.root.join("missing");
    let missing = [missing.as_path()];
    let options = SafeJoinOptions {
        extra_roots: &missing,
        ..SafeJoinOptions::default()
    };
    assert_eq!(safe_join_with(&root, "/uploads/photo.jpg", &options), None);
}

/// NTFS 8.3 short names (`GIT~1` for `.git`) never spell a dot in the
/// request, but resolve to a hidden directory.
#[cfg(windows)]
#[test]
fn safe_join_refuses_short_names_of_hidden_directories() {
    use super::super::safe_join;
    let fixture = Fixture::new();
    let root = fixture.root.join("public");
    std::fs::create_dir_all(root.join(".git")).unwrap();
    std::fs::write(root.join(".git").join("config"), b"secret").unwrap();
    std::fs::write(root.join("index.html"), b"public").unwrap();
    // 8.3 name generation can be disabled on a volume.
    if root.join("GIT~1").exists() {
        assert_eq!(safe_join(&root, "/GIT~1/config"), None);
        assert_eq!(safe_join(&root, "/git~1/config"), None);
    }
    assert!(safe_join(&root, "/index.html").is_some());
}
