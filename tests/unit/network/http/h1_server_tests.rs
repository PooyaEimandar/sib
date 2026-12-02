use super::*;
use crate::network::http::h1_session::MAX_KEPT_BUF_LEN;
#[cfg(feature = "net-ws-server")]
use crate::network::http::session::WsSession;
use crate::network::http::{
    h1_session::H1Session,
    session::{BlockingSession, H1Streaming, HService, Session},
};
use bytes::Bytes;
use std::io;

/// In-memory transport: reads drain `input`, writes are recorded and can fail
/// once after `fail_write_at` bytes.
struct FakeStream {
    input: Vec<u8>,
    read_pos: usize,
    output: Vec<u8>,
    fail_write_at: Option<usize>,
}

impl FakeStream {
    fn new(input: &[u8]) -> Self {
        Self {
            input: input.to_vec(),
            read_pos: 0,
            output: Vec::new(),
            fail_write_at: None,
        }
    }

    fn output(&self) -> String {
        String::from_utf8_lossy(&self.output).into_owned()
    }
}

impl Read for FakeStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.read_pos == self.input.len() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let n = buf.len().min(self.input.len() - self.read_pos);
        buf[..n].copy_from_slice(&self.input[self.read_pos..self.read_pos + n]);
        self.read_pos += n;
        Ok(n)
    }
}

impl Write for FakeStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut n = buf.len();
        if let Some(limit) = self.fail_write_at {
            let room = limit.saturating_sub(self.output.len());
            if room == 0 {
                self.fail_write_at = None;
                return Err(io::Error::other("injected write failure"));
            }
            n = n.min(room);
        }
        self.output.extend_from_slice(&buf[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The output of a future that never has to wait.
fn ready<F: std::future::Future>(future: F) -> F::Output {
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    match std::pin::pin!(future).poll(&mut cx) {
        std::task::Poll::Ready(output) => output,
        std::task::Poll::Pending => panic!("future had to wait"),
    }
}

struct Routes;

impl<'a> HService<H1Session<'a>> for Routes {
    fn call(&self, session: &mut H1Session<'a>) -> io::Result<()> {
        match session.req_path().as_str() {
            "/large" => session
                .status_code(http::StatusCode::OK)
                .header_str("Content-Length", "100")?
                .body(Bytes::from(vec![b'x'; 100]))
                .eom(),
            "/forgot" => {
                session.header_str("X-Staged", "leak")?;
                Ok(())
            }
            "/status-digits" => session
                .header_str("X-Kept", "1")?
                .body(Bytes::from_static(b"made"))
                .write_all_eom(b"201"),
            "/bad-status" => {
                let error = session
                    .write_all_eom(b"HTTP/1.1 200 OK\r\n\r\n")
                    .unwrap_err();
                assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
                session.body(Bytes::from_static(b"ok")).eom()
            }
            "/inject" => {
                for (name, value) in [
                    ("Location", "/x\r\nSet-Cookie: s=evil"),
                    ("X-Lf", "a\nb"),
                    ("X-Nul", "a\0b"),
                    ("Bad Name", "v"),
                    ("X-Split:\r\nSet-Cookie", "v"),
                    ("", "v"),
                ] {
                    let error = session.header_str(name, value).err().unwrap();
                    assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{name:?}");
                    let error = session.headers_str(&[(name, value)]).err().unwrap();
                    assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{name:?}");
                }
                session
                    .header_str("X-Tab", "a\tb")?
                    .body(Bytes::from_static(b"ok"))
                    .eom()
            }
            "/chunked-eom" => session
                .header_str("Transfer-Encoding", "chunked")?
                .body(Bytes::from_static(b"3\r\nabc\r\n0\r\n\r\n"))
                .eom(),
            "/body-async" => {
                let mut parts = Vec::new();
                let timeout = std::time::Duration::from_secs(1);
                while let Some(part) = ready(session.req_body_async(timeout)) {
                    parts.push(part?);
                }
                let rsp = format!(
                    "{}:{}",
                    parts.len(),
                    String::from_utf8_lossy(&parts.concat())
                );
                session.body(Bytes::from(rsp)).eom()
            }
            "/host" => {
                let host = format!("{:?}", session.req_host());
                session.body(Bytes::from(host)).eom()
            }
            "/big-body" => session.body(Bytes::from(vec![b'x'; 1 << 20])).eom(),
            "/upload" => {
                let len = session.req_body(std::time::Duration::from_secs(1))?.len();
                session.body(Bytes::from(len.to_string())).eom()
            }
            "/short-stream" => {
                session.header_str("Content-Length", "10")?;
                session.start_h1_streaming()?;
                session.send_h1_data(b"abcd", false)?;
                session.eom()
            }
            "/long-stream" => {
                session.header_str("Content-Length", "2")?;
                session.start_h1_streaming()?;
                session.send_h1_data(b"abcd", true)
            }
            "/unframed-stream" => {
                session.start_h1_streaming()?;
                session.send_h1_data(b"abcd", true)
            }
            "/unframed-stream-fail" => {
                session.start_h1_streaming()?;
                session.send_h1_data(b"ab", false)?;
                Err(io::Error::other("handler failed mid-body"))
            }
            "/no-length" => session.body(Bytes::from_static(b"abc")).eom(),
            "/no-content" => session
                .status_code(http::StatusCode::NO_CONTENT)
                .header_str("Content-Length", "5")?
                .body(Bytes::from_static(b"hello"))
                .eom(),
            "/not-modified" => session
                .status_code(http::StatusCode::NOT_MODIFIED)
                .header_str("ETag", "\"v1\"")?
                .eom(),
            "/close" => session
                .header_str("Connection", "close")?
                .header_str("Content-Length", "2")?
                .body(Bytes::from_static(b"ok"))
                .eom(),
            "/fail-after-response" => {
                session
                    .header_str("Content-Length", "4")?
                    .body(Bytes::from_static(b"done"))
                    .eom()?;
                Err(io::Error::other("handler failed after its response"))
            }
            "/echo-target" => {
                let rsp = format!("{}|{}", session.req_path(), session.req_query());
                assert_eq!(session.req_path_bytes(), session.req_path().as_bytes());
                session.body(Bytes::from(rsp)).eom()
            }
            "/mismatch" => session
                .header_str("Content-Length", "5")?
                .body(Bytes::from_static(b"abc"))
                .eom(),
            "/stream-head" => {
                session.header_str("Content-Length", "4")?;
                session.start_h1_streaming()?;
                session.send_h1_data(b"abcd", true)
            }
            #[cfg(feature = "net-ws-server")]
            "/ws" => session.ws_accept(),
            #[cfg(feature = "net-ws-server")]
            "/ws-len" => {
                session.ws_accept()?;
                let (_, payload, _) = session.ws_read()?;
                let len = Bytes::from(payload.len().to_string());
                session.ws_write(crate::network::http::ws::OpCode::Text, &len, true)
            }
            _ => session
                .status_code(http::StatusCode::OK)
                .header_str("Content-Length", "2")?
                .body(Bytes::from_static(b"ok"))
                .eom(),
        }
    }
}

fn exchange(stream: &mut FakeStream) -> io::Result<Flow> {
    exchange_with_limit(
        stream,
        crate::network::http::session::DEFAULT_MAX_REQUEST_BODY_BYTES,
    )
}

fn exchange_with_limit(stream: &mut FakeStream, max_body: usize) -> io::Result<Flow> {
    let peer = "127.0.0.1".parse().unwrap();
    let mut conn = Conn::new(ConnLimits {
        max_request_body_bytes: max_body,
        header_timeout: None,
    });
    read_write(stream, &peer, &mut conn, &Routes)
}

/// Whether the connection ends after this exchange, cleanly or not.
fn closes(result: &io::Result<Flow>) -> bool {
    !matches!(result, Ok(Flow::Continue(_)))
}

fn pipelined(first: &str) -> Vec<u8> {
    format!("GET {first} HTTP/1.1\r\nHost: x\r\n\r\nGET /next HTTP/1.1\r\nHost: x\r\n\r\n")
        .into_bytes()
}

#[test]
fn write_failure_mid_response_closes_without_appending_a_500() {
    let mut stream = FakeStream::new(&pipelined("/large"));
    stream.fail_write_at = Some(90);
    assert!(exchange(&mut stream).is_err());
    let out = stream.output();
    assert_eq!(out.matches("HTTP/1.1 ").count(), 1, "{out}");
    assert!(!out.contains(" 500 "), "{out}");
}

#[test]
fn handler_returning_ok_without_a_response_gets_a_500_and_no_leaked_headers() {
    let mut stream = FakeStream::new(&pipelined("/forgot"));
    // The 500 is complete, so the connection closes cleanly (lingering) after it.
    assert_eq!(exchange(&mut stream).unwrap(), Flow::Close);
    let out = stream.output();
    assert!(out.starts_with("HTTP/1.1 500 "), "{out}");
    assert!(out.ends_with("Connection: close\r\n\r\n"), "{out}");
    assert!(!out.contains("X-Staged"), "{out}");
    assert_eq!(out.matches("HTTP/1.1 ").count(), 1, "{out}");
}

#[test]
fn write_all_eom_sends_the_status_with_the_staged_response() {
    let mut stream = FakeStream::new(&pipelined("/status-digits"));
    assert!(matches!(exchange(&mut stream).unwrap(), Flow::Continue(_)));
    let out = stream.output();
    assert!(out.starts_with("HTTP/1.1 201 Created\r\n"), "{out}");
    assert!(out.contains("X-Kept: 1\r\n"), "{out}");
    assert!(
        out.contains("Content-Length: 4\r\n\r\nmadeHTTP/1.1 200 OK\r\n"),
        "{out}"
    );
    assert!(out.ends_with("\r\n\r\nok"), "{out}");
}

#[test]
fn write_all_eom_rejects_anything_but_status_digits() {
    let mut stream = FakeStream::new(&pipelined("/bad-status"));
    assert!(matches!(exchange(&mut stream).unwrap(), Flow::Continue(_)));
    let out = stream.output();
    assert_eq!(out.matches("HTTP/1.1 200 OK\r\n").count(), 2, "{out}");
}

#[test]
fn header_values_and_names_cannot_inject_header_lines() {
    let mut stream = FakeStream::new(&pipelined("/inject"));
    assert!(matches!(exchange(&mut stream).unwrap(), Flow::Continue(_)));
    let out = stream.output();
    assert!(!out.contains("Set-Cookie"), "{out}");
    assert!(!out.contains("evil"), "{out}");
    assert!(out.contains("X-Tab: a\tb\r\n"), "{out}");
    assert_eq!(out.matches("HTTP/1.1 200 OK\r\n").count(), 2, "{out}");
}

#[test]
fn buffered_response_cannot_claim_transfer_encoding() {
    let mut stream = FakeStream::new(&pipelined("/chunked-eom"));
    assert_eq!(exchange(&mut stream).unwrap(), Flow::Close);
    let out = stream.output();
    assert!(out.starts_with("HTTP/1.1 500 "), "{out}");
    assert!(!out.contains("abc"), "{out}");
}

#[test]
fn req_body_async_yields_the_whole_body_once() {
    let mut stream =
        FakeStream::new(b"POST /body-async HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nhello");
    exchange(&mut stream).unwrap();
    let out = stream.output();
    assert!(out.ends_with("\r\n\r\n1:hello"), "{out}");
}

#[test]
fn host_must_be_single_valid_and_present_on_http11() {
    for (head, why) in [
        ("GET / HTTP/1.1\r\n", "missing"),
        ("GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n", "duplicate"),
        ("GET / HTTP/1.1\r\nHost: a@b\r\n", "userinfo"),
        ("GET / HTTP/1.1\r\nHost: a/b\r\n", "path"),
        ("GET / HTTP/1.1\r\nHost: a:99999\r\n", "port range"),
        ("GET / HTTP/1.0\r\nHost: a b\r\n", "space"),
    ] {
        let input = format!("{head}\r\n");
        let mut stream = FakeStream::new(input.as_bytes());
        assert_eq!(exchange(&mut stream).unwrap(), Flow::Close, "{why}");
        let out = stream.output();
        assert!(out.starts_with("HTTP/1.1 400 "), "{why}: {out}");
        assert!(out.ends_with("Connection: close\r\n\r\n"), "{why}: {out}");
    }
    // HTTP/1.0 may leave Host out, and an empty Host is valid.
    for head in ["GET / HTTP/1.0\r\n", "GET / HTTP/1.1\r\nHost:\r\n"] {
        let input = format!("{head}\r\n");
        let mut stream = FakeStream::new(input.as_bytes());
        exchange(&mut stream).unwrap();
        assert!(stream.output().starts_with("HTTP/1.1 200 "), "{head:?}");
    }
}

#[test]
fn req_host_prefers_the_absolute_form_authority() {
    for (target, host, expected) in [
        (
            "http://target.example:8080/host",
            "other",
            r#"Some(("target.example", Some(8080)))"#,
        ),
        (
            "/host",
            "header.example:81",
            r#"Some(("header.example", Some(81)))"#,
        ),
        ("/host", "[::1]:443", r#"Some(("::1", Some(443)))"#),
    ] {
        let input =
            request("GET", target, "HTTP/1.1", "").replace("Host: x", &format!("Host: {host}"));
        let mut stream = FakeStream::new(input.as_bytes());
        exchange(&mut stream).unwrap();
        let out = stream.output();
        assert!(
            out.ends_with(&format!("\r\n\r\n{expected}")),
            "{target}: {out}"
        );
    }
}

#[test]
fn malformed_requests_get_an_answer_before_the_close() {
    let many_headers: String = (0..40).map(|i| format!("X-{i}: v\r\n")).collect();
    let long_head = format!(
        "GET / HTTP/1.1\r\nHost: x\r\nX-Big: {}\r\n",
        "a".repeat(70 * 1024)
    );
    for (input, status) in [
        ("GARBAGE\r\n\r\n".to_owned(), "400 "),
        (
            "GET / HTTP/1.1\r\nHost: x\r\nBad Header: v\r\n\r\n".to_owned(),
            "400 ",
        ),
        (
            format!("GET / HTTP/1.1\r\nHost: x\r\n{many_headers}\r\n"),
            "431 ",
        ),
        (long_head, "431 "),
        (
            "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n".to_owned(),
            "501 ",
        ),
    ] {
        // An earlier pipelined request is still answered first.
        let input = format!("GET /next HTTP/1.1\r\nHost: x\r\n\r\n{input}");
        let mut stream = FakeStream::new(input.as_bytes());
        assert_eq!(serve_all(&mut stream).unwrap(), Flow::Close, "{status}");
        let out = stream.output();
        assert!(out.starts_with("HTTP/1.1 200 "), "{status}: {out}");
        assert!(out.contains(&format!("HTTP/1.1 {status}")), "{out}");
        assert!(
            out.ends_with("Connection: close\r\n\r\n"),
            "{status}: {out}"
        );
    }
}

#[test]
fn grown_buffers_are_released_between_requests() {
    let peer = "127.0.0.1".parse().unwrap();
    let mut conn = Conn::new(ConnLimits {
        max_request_body_bytes: 2 << 20,
        header_timeout: None,
    });
    let mut input = format!(
        "POST /upload HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n",
        1 << 20
    )
    .into_bytes();
    input.resize(input.len() + (1 << 20), b'b');
    input.extend_from_slice(b"GET /big-body HTTP/1.1\r\nHost: x\r\n\r\n");
    let mut stream = FakeStream::new(&input);
    while stream.read_pos < stream.input.len() {
        read_write(&mut stream, &peer, &mut conn, &Routes).unwrap();
    }
    let out = stream.output();
    assert!(out.starts_with("HTTP/1.1 200 "), "{}", &out[..200]);
    assert!(
        out.contains("\r\n\r\n1048576HTTP/1.1 200 "),
        "{}",
        &out[..200]
    );
    // Consumed bytes hide part of a buffer's allocation from `capacity`;
    // reserving takes it back if it is still there, as the next request does.
    conn.req_buf.reserve(BUF_LEN);
    conn.rsp_buf.reserve(BUF_LEN);
    assert!(
        conn.req_buf.capacity() <= MAX_KEPT_BUF_LEN,
        "{}",
        conn.req_buf.capacity()
    );
    assert!(
        conn.rsp_buf.capacity() <= MAX_KEPT_BUF_LEN,
        "{}",
        conn.rsp_buf.capacity()
    );
}

/// Serve until the connection closes or every input byte was read.
fn serve_all(stream: &mut FakeStream) -> io::Result<Flow> {
    let peer = "127.0.0.1".parse().unwrap();
    let mut conn = Conn::new(ConnLimits {
        max_request_body_bytes: 1024,
        header_timeout: None,
    });
    loop {
        let flow = read_write(stream, &peer, &mut conn, &Routes)?;
        if flow == Flow::Close || stream.read_pos == stream.input.len() {
            return Ok(flow);
        }
    }
}

#[test]
fn incomplete_or_unframed_streams_do_not_keep_the_connection() {
    for route in ["/short-stream", "/long-stream", "/unframed-stream"] {
        let mut stream = FakeStream::new(&pipelined(route));
        assert!(closes(&exchange(&mut stream)), "{route}");
        let out = stream.output();
        assert_eq!(out.matches("HTTP/1.1 ").count(), 1, "{route}: {out}");
        assert!(
            !out.ends_with("ok"),
            "{route}: next request was served: {out}"
        );
    }
}

#[test]
fn stream_never_writes_more_than_its_content_length() {
    let mut stream = FakeStream::new(&pipelined("/long-stream"));
    assert!(exchange(&mut stream).is_err());
    assert!(!stream.output().contains("abcd"), "{}", stream.output());
}

#[test]
fn body_at_the_limit_is_served() {
    let mut stream =
        FakeStream::new(b"POST /next HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\n\r\nabcd");
    exchange_with_limit(&mut stream, 4).unwrap();
    assert!(
        stream.output().starts_with("HTTP/1.1 200 "),
        "{}",
        stream.output()
    );
}

#[test]
fn body_over_the_limit_gets_a_413_after_earlier_pipelined_responses() {
    let mut stream = FakeStream::new(
        b"GET /next HTTP/1.1\r\nHost: x\r\n\r\n\
POST /next HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nabcde",
    );
    assert_eq!(exchange_with_limit(&mut stream, 4).unwrap(), Flow::Close);
    let out = stream.output();
    assert!(out.starts_with("HTTP/1.1 200 "), "{out}");
    assert!(out.contains("HTTP/1.1 413 "), "{out}");
    assert!(out.ends_with("Connection: close\r\n\r\n"), "{out}");
    assert_eq!(out.matches("HTTP/1.1 ").count(), 2, "{out}");
}

#[test]
fn content_length_must_be_plain_digits() {
    for value in ["+4", "4\u{a0}", "-0", "0x4", ""] {
        let request =
            format!("POST /next HTTP/1.1\r\nHost: x\r\nContent-Length: {value}\r\n\r\nabcd");
        let mut stream = FakeStream::new(request.as_bytes());
        assert_eq!(exchange(&mut stream).unwrap(), Flow::Close, "{value:?}");
        let out = stream.output();
        assert!(
            out.starts_with("HTTP/1.1 400 "),
            "{value:?} was accepted: {out}"
        );
    }
    let mut stream =
        FakeStream::new(b"POST /next HTTP/1.1\r\nHost: x\r\nContent-Length: \t4 \r\n\r\nabcd");
    exchange(&mut stream).unwrap();
    assert!(
        stream.output().starts_with("HTTP/1.1 200 "),
        "{}",
        stream.output()
    );
}

fn request(method: &str, target: &str, version: &str, extra: &str) -> String {
    format!("{method} {target} {version}\r\nHost: x\r\n{extra}\r\n")
}

#[test]
fn eom_adds_the_length_of_an_unframed_body() {
    let mut stream = FakeStream::new(&pipelined("/no-length"));
    assert_eq!(exchange(&mut stream).unwrap(), Flow::Continue(true));
    let out = stream.output();
    assert!(
        out.contains("Content-Length: 3\r\n\r\nabcHTTP/1.1 200 "),
        "{out}"
    );
    assert!(out.ends_with("\r\n\r\nok"), "{out}");
}

#[test]
fn head_response_has_headers_but_no_body() {
    for (route, length) in [("/", "2"), ("/no-length", "3")] {
        let input = request("HEAD", route, "HTTP/1.1", "") + &request("GET", "/", "HTTP/1.1", "");
        let mut stream = FakeStream::new(input.as_bytes());
        exchange(&mut stream).unwrap();
        let out = stream.output();
        let head = format!("Content-Length: {length}\r\n\r\nHTTP/1.1 200 ");
        assert!(out.contains(&head), "{route}: {out}");
        assert!(out.ends_with("\r\n\r\nok"), "{route}: {out}");
        assert_eq!(out.matches("HTTP/1.1 ").count(), 2, "{route}: {out}");
    }
}

#[test]
fn streamed_head_response_drops_the_body() {
    let input =
        request("HEAD", "/stream-head", "HTTP/1.1", "") + &request("GET", "/", "HTTP/1.1", "");
    let mut stream = FakeStream::new(input.as_bytes());
    exchange(&mut stream).unwrap();
    let out = stream.output();
    assert!(!out.contains("abcd"), "{out}");
    assert!(
        out.contains("Content-Length: 4\r\n\r\nHTTP/1.1 200 "),
        "{out}"
    );
}

#[test]
fn no_content_and_not_modified_carry_no_body_or_length() {
    for route in ["/no-content", "/not-modified"] {
        let mut stream = FakeStream::new(&pipelined(route));
        exchange(&mut stream).unwrap();
        let out = stream.output();
        let (first, next) = out.split_at(out.rfind("HTTP/1.1 200 ").unwrap());
        assert!(!first.contains("Content-Length"), "{route}: {out}");
        assert!(first.ends_with("\r\n\r\n"), "{route}: {out}");
        assert!(!first.contains("hello"), "{route}: {out}");
        assert!(next.ends_with("\r\n\r\nok"), "{route}: {out}");
    }
}

#[test]
fn body_length_must_match_a_staged_content_length() {
    let mut stream = FakeStream::new(&pipelined("/mismatch"));
    assert_eq!(exchange(&mut stream).unwrap(), Flow::Close);
    let out = stream.output();
    assert!(out.starts_with("HTTP/1.1 500 "), "{out}");
    assert!(!out.contains("abc"), "{out}");
}

#[test]
fn connection_close_request_ends_the_connection() {
    for (version, extra) in [
        ("HTTP/1.1", "Connection: keep-alive, close\r\n"),
        ("HTTP/1.0", ""),
    ] {
        let input = request("GET", "/", version, extra) + &request("GET", "/next", "HTTP/1.1", "");
        let mut stream = FakeStream::new(input.as_bytes());
        assert_eq!(exchange(&mut stream).unwrap(), Flow::Close, "{version}");
        let out = stream.output();
        assert!(out.contains("Connection: close\r\n"), "{version}: {out}");
        assert_eq!(out.matches("HTTP/1.1 ").count(), 1, "{version}: {out}");
    }
}

#[test]
fn http10_keep_alive_is_kept_and_confirmed() {
    let input = request("GET", "/", "HTTP/1.0", "Connection: Keep-Alive\r\n")
        + &request("GET", "/next", "HTTP/1.0", "Connection: keep-alive\r\n");
    let mut stream = FakeStream::new(input.as_bytes());
    assert!(matches!(exchange(&mut stream).unwrap(), Flow::Continue(_)));
    let out = stream.output();
    assert_eq!(
        out.matches("Connection: keep-alive\r\n").count(),
        2,
        "{out}"
    );
}

#[test]
fn response_connection_close_ends_the_connection() {
    let mut stream = FakeStream::new(&pipelined("/close"));
    assert_eq!(exchange(&mut stream).unwrap(), Flow::Close);
    let out = stream.output();
    assert_eq!(out.matches("Connection: close").count(), 1, "{out}");
    assert_eq!(out.matches("HTTP/1.1 ").count(), 1, "{out}");
}

#[test]
fn write_all_eom_with_connection_close_ends_the_connection() {
    struct Raw;
    impl<S: BlockingSession> HService<S> for Raw {
        fn call(&self, session: &mut S) -> io::Result<()> {
            session
                .header_str("connection", "Close")?
                .write_all_eom(b"200")
        }
    }
    let mut stream = FakeStream::new(&pipelined("/"));
    let mut conn = Conn::new(ConnLimits {
        max_request_body_bytes: 1024,
        header_timeout: None,
    });
    let peer = "127.0.0.1".parse().unwrap();
    assert_eq!(
        read_write(&mut stream, &peer, &mut conn, &Raw).unwrap(),
        Flow::Close
    );
    let out = stream.output();
    assert!(out.starts_with("HTTP/1.1 200 OK\r\n"), "{out}");
    assert_eq!(out.matches("HTTP/1.1 ").count(), 1, "{out}");
}

#[test]
fn unframed_stream_says_it_closes() {
    let mut stream = FakeStream::new(&pipelined("/unframed-stream"));
    assert_eq!(exchange(&mut stream).unwrap(), Flow::Close);
    let out = stream.output();
    assert!(out.contains("Connection: close\r\n\r\nabcd"), "{out}");
}

#[test]
fn failed_close_delimited_stream_is_aborted_not_closed_cleanly() {
    // A clean close (TLS close_notify, then FIN) would mark the body complete.
    let mut stream = FakeStream::new(&pipelined("/unframed-stream-fail"));
    let error = exchange(&mut stream).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
    let out = stream.output();
    assert_eq!(out.matches("HTTP/1.1 ").count(), 1, "{out}");
}

#[test]
fn pipelined_request_after_a_handler_error_is_still_served() {
    let mut stream = FakeStream::new(&pipelined("/fail-after-response"));
    assert!(matches!(exchange(&mut stream).unwrap(), Flow::Continue(_)));
    let out = stream.output();
    assert!(out.contains("\r\n\r\ndoneHTTP/1.1 200 "), "{out}");
    assert!(out.ends_with("\r\n\r\nok"), "{out}");
}

#[test]
fn req_path_leaves_out_the_query() {
    for target in [
        "/echo-target?a=1&b=2",
        "http://example.com/echo-target?a=1&b=2",
    ] {
        let input = request("GET", target, "HTTP/1.1", "");
        let mut stream = FakeStream::new(input.as_bytes());
        exchange(&mut stream).unwrap();
        let out = stream.output();
        assert!(
            out.ends_with("\r\n\r\n/echo-target|a=1&b=2"),
            "{target}: {out}"
        );
    }
}

#[test]
fn request_head_must_complete_within_the_header_timeout() {
    let peer = "127.0.0.1".parse().unwrap();
    let mut conn = Conn::new(ConnLimits {
        max_request_body_bytes: 1024,
        header_timeout: Some(std::time::Duration::from_millis(20)),
    });
    let mut stream = FakeStream::new(b"GET / HTTP/1.1\r\nHost: x\r\n");
    assert!(matches!(
        read_write(&mut stream, &peer, &mut conn, &Routes),
        Ok(Flow::Continue(_))
    ));
    // More bytes keep coming, but the head never ends.
    std::thread::sleep(std::time::Duration::from_millis(30));
    stream.input.extend_from_slice(b"X-Drip: 1\r\n");
    let err = read_write(&mut stream, &peer, &mut conn, &Routes).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    assert!(stream.output().is_empty());
}

#[test]
fn completed_request_restarts_the_header_timeout() {
    let peer = "127.0.0.1".parse().unwrap();
    let mut conn = Conn::new(ConnLimits {
        max_request_body_bytes: 1024,
        header_timeout: Some(std::time::Duration::from_millis(200)),
    });
    let mut stream = FakeStream::new(b"GET / HTTP/1.1\r\nHost: x\r\n");
    read_write(&mut stream, &peer, &mut conn, &Routes).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(150));
    // The first head completes and a second one starts in the same read.
    stream.input.extend_from_slice(b"\r\nGET / HTTP/1.1\r\n");
    read_write(&mut stream, &peer, &mut conn, &Routes).unwrap();
    // Past the first head's deadline, within the second's.
    std::thread::sleep(std::time::Duration::from_millis(100));
    stream.input.extend_from_slice(b"Host: x\r\n");
    read_write(&mut stream, &peer, &mut conn, &Routes).unwrap();
    stream.input.extend_from_slice(b"\r\n");
    read_write(&mut stream, &peer, &mut conn, &Routes).unwrap();
    assert_eq!(stream.output().matches("HTTP/1.1 200 ").count(), 2);
}

#[test]
fn read_keeps_earlier_bytes_and_appends_new_ones() {
    let mut buf = BytesMut::from(&b"head"[..]);
    let mut stream = FakeStream::new(b"tail");
    assert!(read(&mut stream, &mut buf).unwrap());
    assert_eq!(&buf[..], b"headtail");
    // Nothing more to read: the buffer is unchanged.
    assert!(!read(&mut stream, &mut buf).unwrap());
    assert_eq!(&buf[..], b"headtail");
}

#[cfg(feature = "net-ws-server")]
#[test]
fn ws_accept_rejects_a_plain_request_and_closes() {
    let mut stream = FakeStream::new(&pipelined("/ws"));
    assert_eq!(exchange(&mut stream).unwrap(), Flow::Close);
    let out = stream.output();
    assert!(out.starts_with("HTTP/1.1 400 "), "{out}");
    assert!(out.contains("Connection: close\r\n"), "{out}");
    assert_eq!(out.matches("HTTP/1.1 ").count(), 1, "{out}");
}

#[cfg(feature = "net-ws-server")]
#[test]
fn ws_accept_echoes_only_the_first_subprotocol() {
    let input = request(
        "GET",
        "/ws",
        "HTTP/1.1",
        "Upgrade: websocket\r\nConnection: Upgrade\r\n\
Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\
Sec-WebSocket-Protocol: token-abc, chat\r\n",
    );
    let mut stream = FakeStream::new(input.as_bytes());
    // The handler returns after the upgrade, which ends the connection.
    assert_eq!(exchange(&mut stream).unwrap(), Flow::Close);
    let out = stream.output();
    assert!(out.starts_with("HTTP/1.1 101 "), "{out}");
    assert!(
        out.contains("\r\nSec-WebSocket-Protocol: token-abc\r\n\r\n"),
        "{out}"
    );
}

#[cfg(feature = "net-ws-server")]
#[test]
fn ws_read_takes_frames_up_to_the_async_session_limit() {
    let mut input = request(
        "GET",
        "/ws-len",
        "HTTP/1.1",
        "Upgrade: websocket\r\nConnection: Upgrade\r\n\
Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n",
    )
    .into_bytes();
    // A masked binary frame of 100 000 bytes (mask key zero), over the old 32 KiB cap.
    let len: u64 = 100_000;
    input.extend_from_slice(&[0x82, 0x80 | 127]);
    input.extend_from_slice(&len.to_be_bytes());
    input.extend_from_slice(&[0; 4]);
    input.resize(input.len() + len as usize, b'w');
    let mut stream = FakeStream::new(&input);
    assert_eq!(exchange(&mut stream).unwrap(), Flow::Close);
    assert!(stream.output().starts_with("HTTP/1.1 101 "));
    assert!(
        stream.output.ends_with(b"\r\n\r\n\x81\x06100000"),
        "{:?}",
        stream.output()
    );
}
