use super::*;
use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Records what is written; reads end at once.
#[derive(Default)]
struct Wire(Vec<u8>);

impl AsyncRead for Wire {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Wire {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.0.extend_from_slice(bytes);
        Poll::Ready(Ok(bytes.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

fn session<'a>(
    wire: &'a mut Wire,
    method: Method,
    version: Version,
    uri: &str,
    headers: &[(&str, &str)],
) -> H1SessionAsync<'a> {
    let mut map = HeaderMap::new();
    for (name, value) in headers {
        map.append(
            HeaderName::from_bytes(name.as_bytes()).unwrap(),
            HeaderValue::from_str(value).unwrap(),
        );
    }
    let keep_alive = version == Version::HTTP_11;
    H1SessionAsync::new(
        "127.0.0.1".parse().unwrap(),
        wire,
        (method, version),
        uri.parse().unwrap(),
        (map, Bytes::new()),
        keep_alive,
        false,
    )
}

#[tokio::test(flavor = "current_thread")]
async fn buffered_response_must_match_its_content_length() {
    for (length, body) in [("5", &b"abc"[..]), ("2", b"abc")] {
        let mut wire = Wire::default();
        let mut s = session(&mut wire, Method::GET, Version::HTTP_11, "/", &[]);
        s.header_str("Content-Length", length).unwrap();
        s.body(Bytes::copy_from_slice(body));
        let error = s.eom_async().await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{length}");
        // Nothing was written, so the server can still answer with a 500.
        assert!(!s.response_started(), "{length}");
        drop(s);
        assert!(wire.0.is_empty(), "{length}");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn buffered_response_cannot_claim_transfer_encoding() {
    let mut wire = Wire::default();
    let mut s = session(&mut wire, Method::GET, Version::HTTP_11, "/", &[]);
    s.header_str("Transfer-Encoding", "chunked").unwrap();
    s.body(Bytes::from_static(b"abc"));
    let error = s.eom_async().await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert!(!s.response_started());
}

#[tokio::test(flavor = "current_thread")]
async fn buffered_response_with_a_matching_length_is_sent() {
    let mut wire = Wire::default();
    let mut s = session(&mut wire, Method::GET, Version::HTTP_11, "/", &[]);
    s.header_str("Content-Length", " 3").unwrap();
    s.body(Bytes::from_static(b"abc"));
    s.eom_async().await.unwrap();
    drop(s);
    let out = String::from_utf8(wire.0).unwrap();
    assert!(out.contains("content-length: 3\r\n"), "{out}");
    assert!(out.ends_with("\r\n\r\nabc"), "{out}");
}

#[tokio::test(flavor = "current_thread")]
async fn header_values_go_out_as_their_bytes() {
    let mut wire = Wire::default();
    let mut s = session(&mut wire, Method::GET, Version::HTTP_11, "/", &[]);
    s.header(
        HeaderName::from_static("x-name"),
        HeaderValue::from_bytes("Jos\u{e9}".as_bytes()).unwrap(),
    )
    .unwrap();
    s.eom_async().await.unwrap();
    drop(s);
    let needle = b"x-name: Jos\xc3\xa9\r\n";
    assert!(
        wire.0.windows(needle.len()).any(|w| w == needle),
        "{}",
        String::from_utf8_lossy(&wire.0)
    );
}

#[tokio::test(flavor = "current_thread")]
async fn handler_connection_close_wins_over_http10_keep_alive() {
    let mut wire = Wire::default();
    let mut s = H1SessionAsync::new(
        "127.0.0.1".parse().unwrap(),
        &mut wire,
        (Method::GET, Version::HTTP_10),
        Uri::from_static("/"),
        (HeaderMap::new(), Bytes::new()),
        true,
        false,
    );
    s.header_str("Connection", "close").unwrap();
    s.eom_async().await.unwrap();
    assert!(!s.keep_alive());
    drop(s);
    let out = String::from_utf8(wire.0).unwrap().to_lowercase();
    assert!(out.contains("connection: close\r\n"), "{out}");
    assert!(!out.contains("keep-alive"), "{out}");
}

#[tokio::test(flavor = "current_thread")]
async fn http10_keep_alive_is_confirmed() {
    let mut wire = Wire::default();
    let mut s = H1SessionAsync::new(
        "127.0.0.1".parse().unwrap(),
        &mut wire,
        (Method::GET, Version::HTTP_10),
        Uri::from_static("/"),
        (HeaderMap::new(), Bytes::new()),
        true,
        false,
    );
    s.eom_async().await.unwrap();
    assert!(s.keep_alive());
    drop(s);
    let out = String::from_utf8(wire.0).unwrap();
    assert!(out.contains("connection: keep-alive\r\n"), "{out}");
}

#[test]
fn req_host_prefers_the_absolute_form_authority() {
    let mut wire = Wire::default();
    let s = session(
        &mut wire,
        Method::GET,
        Version::HTTP_11,
        "http://target.example:8080/x",
        &[("host", "other.example")],
    );
    assert_eq!(
        s.req_host(),
        Some(("target.example".to_owned(), Some(8080)))
    );
    drop(s);
    let s = session(
        &mut wire,
        Method::GET,
        Version::HTTP_11,
        "/x",
        &[("host", "other.example:81")],
    );
    assert_eq!(s.req_host(), Some(("other.example".to_owned(), Some(81))));
}

#[cfg(feature = "net-ws-server")]
#[tokio::test(flavor = "current_thread")]
async fn ws_accept_async_rejects_a_request_that_is_not_an_upgrade() {
    use crate::network::http::session::WsSessionAsync;
    // A key alone, on a POST without Upgrade, is not a WebSocket handshake.
    let mut wire = Wire::default();
    let mut s = session(
        &mut wire,
        Method::POST,
        Version::HTTP_11,
        "/ws",
        &[
            ("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ=="),
            ("sec-websocket-version", "13"),
        ],
    );
    let error = s.ws_accept_async().await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert!(!s.keep_alive());
    assert!(!s.is_ws());
    drop(s);
    let out = String::from_utf8(wire.0).unwrap();
    assert!(out.starts_with("HTTP/1.1 400 "), "{out}");
    assert!(out.contains("connection: close\r\n"), "{out}");
}
