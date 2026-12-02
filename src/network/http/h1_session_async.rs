use crate::network::http::session::{BlockingSession, H1Streaming, H1StreamingAsync, Session};
use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri, Version, header};
use std::net::IpAddr;

#[cfg(feature = "net-ws-server")]
use crate::network::http::ws;

/// How a streamed response body is delimited.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StreamBody {
    /// Content-Length; `h1_streaming_remaining` bytes are still owed.
    Length,
    /// HTTP/1.1 chunked encoding.
    Chunked,
    /// HTTP/1.0 has no chunked encoding: closing the connection ends the body.
    UntilClose,
    /// HEAD, 1xx, 204 and 304 responses have no body; data is dropped.
    Empty,
}

/// The connection an [`H1SessionAsync`] reads from and writes to, whatever
/// its transport (plain TCP, TLS, or a test stream).
pub(crate) trait AsyncIo: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin {}

impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin> AsyncIo for T {}

/// One request on the HTTP/1.1 side of the HTTP/2 server (`start_h2_tls`,
/// `serve_h2_tls`, `serve_http1`).
pub struct H1SessionAsync<'a> {
    peer: IpAddr,

    // request
    method: Method,
    req_body: Bytes,
    req_body_taken: bool,
    req_headers: HeaderMap,
    uri: Uri,
    version: Version,

    // response
    rsp_body: Bytes,
    rsp_headers: HeaderMap,
    rsp_status: StatusCode,

    // connection state
    keep_alive: bool,
    sent: bool,
    // set before the first response write, so a write that fails partway
    // still counts as a started response
    rsp_started: bool,

    // streaming state (fixed length, or HTTP/1.1 chunked when unknown)
    h1_streaming_headers_sent: bool,
    h1_streaming: bool,
    h1_streaming_remaining: Option<u64>,
    h1_stream_body: StreamBody,

    // underlying transport
    stream: &'a mut dyn AsyncIo,

    #[cfg(feature = "net-ws-server")]
    ws_scratch: bytes::BytesMut,

    // time allowed for the rest of a WebSocket frame once part of it arrived
    #[cfg(feature = "net-ws-server")]
    ws_frame_timeout: Option<std::time::Duration>,

    #[cfg(feature = "net-ws-server")]
    is_ws: bool,
}

impl<'a> H1SessionAsync<'a> {
    #[allow(unused_variables)]
    pub fn new<S>(
        peer: IpAddr,
        stream: &'a mut S,
        method_version: (Method, Version),
        uri: Uri,
        req: (HeaderMap, Bytes),
        keep_alive: bool,
        is_ws: bool,
    ) -> Self
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        Self {
            peer,
            stream,
            method: method_version.0,
            uri,
            version: method_version.1,
            req_headers: req.0,
            req_body: req.1,
            req_body_taken: false,

            rsp_body: Bytes::new(),
            rsp_headers: HeaderMap::new(),
            rsp_status: StatusCode::OK,

            keep_alive,
            sent: false,
            rsp_started: false,

            h1_streaming_headers_sent: false,
            h1_streaming: false,
            h1_streaming_remaining: None,
            h1_stream_body: StreamBody::Chunked,

            #[cfg(feature = "net-ws-server")]
            ws_scratch: bytes::BytesMut::new(),

            #[cfg(feature = "net-ws-server")]
            ws_frame_timeout: None,

            #[cfg(feature = "net-ws-server")]
            is_ws,
        }
    }

    /// Once part of a WebSocket frame arrived, the rest must follow within
    /// `timeout`. Waiting for the next frame is not limited.
    #[cfg(feature = "net-ws-server")]
    pub fn with_ws_frame_timeout(mut self, timeout: Option<std::time::Duration>) -> Self {
        self.ws_frame_timeout = timeout;
        self
    }

    #[inline]
    pub fn keep_alive(&self) -> bool {
        self.keep_alive
            && !self
                .rsp_headers
                .get_all(header::CONNECTION)
                .iter()
                .filter_map(|v| v.to_str().ok())
                .flat_map(|v| v.split(','))
                .any(|v| v.trim().eq_ignore_ascii_case("close"))
    }

    #[inline]
    pub fn response_sent(&self) -> bool {
        self.sent
    }

    /// True once response bytes reached the transport, even if the response is unfinished.
    #[inline]
    pub fn response_started(&self) -> bool {
        self.rsp_started
    }

    /// Forget a response the handler staged but never sent, so an error
    /// response cannot inherit its status, framing headers or body.
    pub fn reset_response(&mut self) {
        self.rsp_status = StatusCode::OK;
        self.rsp_headers.clear();
        self.rsp_body = Bytes::new();
        self.h1_streaming = false;
        self.h1_streaming_remaining = None;
    }

    fn write_blocking(&mut self, data: &[u8]) -> std::io::Result<()> {
        use tokio::io::AsyncWriteExt;

        let handle = tokio::runtime::Handle::try_current()
            .map_err(|_| std::io::Error::other("H1SessionAsync requires a Tokio runtime"))?;

        // block_in_place is only valid on multi-thread runtime.
        if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::CurrentThread {
            return Err(std::io::Error::other(
                "H1SessionAsync blocking writes are not supported on Tokio current-thread runtime. \
                 Use the async APIs (eom_async / streaming async) or run a multi-thread runtime.",
            ));
        }

        tokio::task::block_in_place(|| {
            handle.block_on(async {
                self.stream.write_all(data).await?;
                self.stream.flush().await?;
                Ok::<(), std::io::Error>(())
            })
        })
    }

    /// Pick how the streamed body is delimited and set the framing headers:
    /// no body for HEAD, 1xx, 204 and 304; Content-Length when the handler set
    /// one; otherwise chunked for HTTP/1.1, and for HTTP/1.0 (which has no
    /// chunked encoding) a body that ends when the connection closes.
    fn prepare_h1_streaming(&mut self) -> std::io::Result<()> {
        self.h1_streaming = true;
        self.h1_streaming_headers_sent = false;
        self.h1_streaming_remaining = None;
        if self.response_must_not_have_body() {
            // A HEAD response may keep the Content-Length of the GET response.
            if self.method != Method::HEAD {
                self.rsp_headers.remove(header::CONTENT_LENGTH);
            }
            self.rsp_headers.remove(header::TRANSFER_ENCODING);
            self.h1_stream_body = StreamBody::Empty;
            return Ok(());
        }

        let length = self.staged_length()?;
        self.h1_streaming_remaining = length;
        if let Some(length) = length {
            // Exactly one framing mechanism, and one canonical length field.
            self.rsp_headers.remove(header::TRANSFER_ENCODING);
            self.rsp_headers.insert(
                header::CONTENT_LENGTH,
                HeaderValue::from_str(&length.to_string()).map_err(std::io::Error::other)?,
            );
            self.h1_stream_body = StreamBody::Length;
        } else if self.version == Version::HTTP_10 {
            self.rsp_headers.remove(header::TRANSFER_ENCODING);
            // response_head then says Connection: close, and the server closes.
            self.keep_alive = false;
            self.h1_stream_body = StreamBody::UntilClose;
        } else {
            self.rsp_headers.insert(
                header::TRANSFER_ENCODING,
                HeaderValue::from_static("chunked"),
            );
            self.h1_stream_body = StreamBody::Chunked;
        }
        Ok(())
    }

    /// The handler's Content-Length: digits only, and every copy the same.
    fn staged_length(&self) -> std::io::Result<Option<u64>> {
        let invalid = |msg| std::io::Error::new(std::io::ErrorKind::InvalidInput, msg);
        let mut length = None;
        for value in self.rsp_headers.get_all(header::CONTENT_LENGTH) {
            let value = value.as_bytes().trim_ascii();
            if value.is_empty() || !value.iter().all(u8::is_ascii_digit) {
                return Err(invalid("invalid Content-Length"));
            }
            let parsed = std::str::from_utf8(value)
                .ok()
                .and_then(|v| v.parse::<u64>().ok())
                .ok_or_else(|| invalid("invalid Content-Length"))?;
            if length.is_some_and(|previous| previous != parsed) {
                return Err(invalid("conflicting Content-Length headers"));
            }
            length = Some(parsed);
        }
        Ok(length)
    }

    fn remaining_after_chunk(&self, size: usize, last: bool) -> std::io::Result<Option<u64>> {
        let Some(remaining) = self.h1_streaming_remaining else {
            return Ok(None);
        };
        let remaining = remaining.checked_sub(size as u64).ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "stream exceeds Content-Length",
            )
        })?;
        if last && remaining != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "stream ended before Content-Length",
            ));
        }
        Ok(Some(remaining))
    }

    /// Apply the Connection rules and serialize the status line and headers.
    /// A handler's `Connection: close` ends the connection whatever the
    /// client asked for.
    fn response_head(&mut self) -> Vec<u8> {
        // A 101 response must keep its Connection: Upgrade.
        if self.rsp_status != StatusCode::SWITCHING_PROTOCOLS {
            if !self.keep_alive() {
                self.keep_alive = false;
                self.rsp_headers
                    .insert(header::CONNECTION, HeaderValue::from_static("close"));
            } else if self.version == Version::HTTP_10
                && !self
                    .rsp_headers
                    .get_all(header::CONNECTION)
                    .iter()
                    .flat_map(|v| v.as_bytes().split(|&b| b == b','))
                    .any(|v| v.trim_ascii().eq_ignore_ascii_case(b"keep-alive"))
            {
                self.rsp_headers
                    .append(header::CONNECTION, HeaderValue::from_static("keep-alive"));
            }
        }

        let ver = match self.version {
            Version::HTTP_10 => "HTTP/1.0",
            _ => "HTTP/1.1",
        };
        let reason = self.rsp_status.canonical_reason().unwrap_or("OK");

        let mut head = Vec::with_capacity(256);
        head.extend_from_slice(ver.as_bytes());
        head.push(b' ');
        head.extend_from_slice(self.rsp_status.as_str().as_bytes());
        head.push(b' ');
        head.extend_from_slice(reason.as_bytes());
        head.extend_from_slice(b"\r\n");

        // Values go out as their bytes: HeaderValue already rules out CR, LF
        // and NUL, and may hold non-ASCII (obs-text) bytes.
        for (k, v) in self.rsp_headers.iter() {
            head.extend_from_slice(k.as_str().as_bytes());
            head.extend_from_slice(b": ");
            head.extend_from_slice(v.as_bytes());
            head.extend_from_slice(b"\r\n");
        }
        head.extend_from_slice(b"\r\n");
        head
    }

    #[inline]
    fn response_must_not_have_body(&self) -> bool {
        let code = self.rsp_status.as_u16();
        self.method == Method::HEAD
            || (100..200).contains(&code)
            || self.rsp_status == StatusCode::NO_CONTENT
            || self.rsp_status == StatusCode::NOT_MODIFIED
    }

    #[cfg(feature = "net-ws-server")]
    #[inline]
    pub fn ws_seed(&mut self, data: &[u8]) {
        if !data.is_empty() {
            self.ws_scratch.extend_from_slice(data);
        }
    }
}

#[async_trait::async_trait(?Send)]
impl Session for H1SessionAsync<'_> {
    #[inline]
    fn peer_addr(&self) -> &IpAddr {
        &self.peer
    }

    /// The authority of an absolute-form or CONNECT target, which RFC 9112
    /// §3.2.2 puts before Host, else the Host header.
    #[inline]
    fn req_host(&self) -> Option<(String, Option<u16>)> {
        use crate::network::http::server::parse_authority;
        if let Some(authority) = self.uri.authority()
            && let Some(a) = parse_authority(authority.as_str())
        {
            return Some(a);
        }
        let v = self.req_headers.get(header::HOST)?.to_str().ok()?;
        parse_authority(v)
    }

    #[inline]
    fn req_method(&self) -> Method {
        self.method.clone()
    }

    #[inline]
    fn req_method_str(&self) -> Option<&str> {
        Some(self.method.as_str())
    }

    #[inline]
    fn req_path(&self) -> String {
        self.uri.path().to_string()
    }

    #[inline]
    fn req_path_bytes(&self) -> &[u8] {
        self.uri.path().as_bytes()
    }

    #[inline]
    fn req_query(&self) -> String {
        self.uri.query().map(|q| q.to_string()).unwrap_or_default()
    }

    #[inline]
    fn req_http_version(&self) -> Version {
        self.version
    }

    #[inline]
    fn req_headers(&self) -> HeaderMap {
        self.req_headers.clone()
    }

    #[inline]
    fn req_header(&self, header: &HeaderName) -> Option<HeaderValue> {
        self.req_headers.get(header).cloned()
    }

    #[inline]
    async fn req_body_async(
        &mut self,
        _timeout: std::time::Duration,
    ) -> Option<std::io::Result<Bytes>> {
        // The body is already buffered: yield it once, then report it drained.
        if std::mem::replace(&mut self.req_body_taken, true) {
            return None;
        }
        Some(Ok(self.req_body.clone()))
    }

    #[inline]
    fn status_code(&mut self, code: StatusCode) -> &mut Self {
        self.rsp_status = code;
        self
    }

    // Append like the other sessions: repeated fields such as Set-Cookie must all be sent.
    #[inline]
    fn header(&mut self, key: HeaderName, val: HeaderValue) -> std::io::Result<&mut Self> {
        self.rsp_headers.append(key, val);
        Ok(self)
    }

    #[inline]
    fn header_str(&mut self, name: &str, value: &str) -> std::io::Result<&mut Self> {
        let header_name = HeaderName::from_bytes(name.as_bytes()).map_err(std::io::Error::other)?;
        let header_value = HeaderValue::from_str(value).map_err(std::io::Error::other)?;
        self.rsp_headers.append(header_name, header_value);
        Ok(self)
    }

    #[inline]
    fn headers(&mut self, headers: &HeaderMap) -> std::io::Result<&mut Self> {
        for (k, v) in headers.iter() {
            self.rsp_headers.append(k.clone(), v.clone());
        }
        Ok(self)
    }

    #[inline]
    fn headers_str(&mut self, header_val: &[(&str, &str)]) -> std::io::Result<&mut Self> {
        for (name, value) in header_val.iter() {
            let header_name =
                HeaderName::from_bytes(name.as_bytes()).map_err(std::io::Error::other)?;
            let header_value = HeaderValue::from_str(value).map_err(std::io::Error::other)?;
            self.rsp_headers.append(header_name, header_value);
        }
        Ok(self)
    }

    #[inline]
    fn body(&mut self, body: Bytes) -> &mut Self {
        self.rsp_body = body;
        self
    }

    #[inline]
    async fn eom_async(&mut self) -> std::io::Result<()> {
        use tokio::io::AsyncWriteExt;

        if self.rsp_started {
            return Err(std::io::Error::other("response already started"));
        }

        // HEAD describes the GET representation. 1xx/204 forbid Content-Length;
        // omit it on 304 rather than inventing a zero-length representation.
        if self.response_must_not_have_body() {
            if self.rsp_status.is_informational()
                || self.rsp_status == StatusCode::NO_CONTENT
                || self.rsp_status == StatusCode::NOT_MODIFIED
            {
                self.rsp_headers.remove(header::CONTENT_LENGTH);
            } else if !self.rsp_headers.contains_key(header::CONTENT_LENGTH) {
                self.rsp_headers.insert(
                    header::CONTENT_LENGTH,
                    HeaderValue::from_str(&self.rsp_body.len().to_string())
                        .map_err(std::io::Error::other)?,
                );
            }
            self.rsp_body = Bytes::new();
            self.rsp_headers.remove(header::TRANSFER_ENCODING);
        } else {
            // The same rules as the sync session: framed by Content-Length
            // alone, which must match the body. Nothing is written on failure.
            let body_len = self.rsp_body.len() as u64;
            crate::network::http::session::check_h1_buffered_framing(
                self.staged_length()?,
                self.rsp_headers.contains_key(header::TRANSFER_ENCODING),
                body_len,
            )?;
            self.rsp_headers.insert(
                header::CONTENT_LENGTH,
                HeaderValue::from_str(&body_len.to_string()).map_err(std::io::Error::other)?,
            );
        }

        let head = self.response_head();
        self.rsp_started = true;
        self.stream.write_all(&head).await?;
        if !self.rsp_body.is_empty() {
            self.stream.write_all(&self.rsp_body).await?;
        }
        self.stream.flush().await?;
        self.sent = true;
        Ok(())
    }
}

/// Blocks the Tokio worker: fails on a current-thread runtime.
impl BlockingSession for H1SessionAsync<'_> {
    #[inline]
    fn req_body(&mut self, _timeout: std::time::Duration) -> std::io::Result<&[u8]> {
        Ok(&self.req_body)
    }

    #[inline]
    fn write_all_eom(&mut self, status: &[u8]) -> std::io::Result<()> {
        let status = StatusCode::from_bytes(status)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
        self.status_code(status);
        self.eom()
    }

    #[inline]
    fn eom(&mut self) -> std::io::Result<()> {
        if self.sent {
            return Err(std::io::Error::other("response already sent"));
        }

        if self.h1_streaming {
            if !self.h1_streaming_headers_sent {
                // will error (not panic) on current-thread runtime
                self.start_h1_streaming()?;
            }
            // Only a chunked stream has a terminator; a fixed-length one must be complete.
            match (self.h1_stream_body, self.h1_streaming_remaining) {
                (StreamBody::Chunked, _) => self.write_blocking(b"0\r\n\r\n")?,
                (StreamBody::Length, Some(n)) if n != 0 => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "stream ended before Content-Length",
                    ));
                }
                _ => {}
            }
            self.sent = true;
            return Ok(());
        }

        let handle = tokio::runtime::Handle::try_current()
            .map_err(|_| std::io::Error::other("H1SessionAsync requires a Tokio runtime"))?;

        if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::CurrentThread {
            return Err(std::io::Error::other(
                "H1SessionAsync::eom() (sync) is not supported on Tokio current-thread runtime; \
                 use eom_async().await or run a multi-thread runtime.",
            ));
        }

        tokio::task::block_in_place(|| handle.block_on(async { self.eom_async().await }))
    }
}

/// Blocks the Tokio worker: fails on a current-thread runtime.
impl H1Streaming for H1SessionAsync<'_> {
    #[inline]
    fn start_h1_streaming(&mut self) -> std::io::Result<()> {
        // If we’re on a current-thread runtime, this returns an error instead of panicking.
        // Prefer calling the handler using async + send_h1_data_async() via the service layer
        // or switch the server runtime to multi-thread
        if self.sent {
            return Err(std::io::Error::other("response already sent"));
        }
        if self.h1_streaming_headers_sent {
            return Ok(());
        }
        if self.rsp_started {
            return Err(std::io::Error::other(
                "response head was only partly written",
            ));
        }
        self.prepare_h1_streaming()?;
        let head = self.response_head();

        self.rsp_started = true;
        self.write_blocking(&head)?;
        self.h1_streaming_headers_sent = true;
        Ok(())
    }

    #[inline]
    fn send_h1_data(&mut self, data: &[u8], last: bool) -> std::io::Result<()> {
        if self.sent {
            return Err(std::io::Error::other("response already sent"));
        }
        if !self.h1_streaming {
            return Err(std::io::Error::other(
                "start_h1_streaming() must be called before send_h1_data()",
            ));
        }
        if !self.h1_streaming_headers_sent {
            return Err(std::io::Error::other(
                "internal error: streaming headers not sent",
            ));
        }

        let remaining = self.remaining_after_chunk(data.len(), last)?;
        let chunked = self.h1_stream_body == StreamBody::Chunked;
        if !data.is_empty() && self.h1_stream_body != StreamBody::Empty {
            if chunked {
                use core::fmt::Write;
                let mut s = heapless::String::<32>::new();
                write!(&mut s, "{:X}\r\n", data.len()).map_err(std::io::Error::other)?;
                self.write_blocking(s.as_bytes())?;
            }
            self.write_blocking(data)?;
            if chunked {
                self.write_blocking(b"\r\n")?;
            }
        }
        if last {
            if chunked {
                self.write_blocking(b"0\r\n\r\n")?;
            }
            self.sent = true;
        }
        self.h1_streaming_remaining = remaining;

        Ok(())
    }
}

#[async_trait::async_trait(?Send)]
impl H1StreamingAsync for H1SessionAsync<'_> {
    /// Async header flush, preserving a known length or using chunked encoding.
    async fn start_h1_streaming_async(&mut self) -> std::io::Result<()> {
        use tokio::io::AsyncWriteExt;

        if self.sent {
            return Err(std::io::Error::other("response already sent"));
        }
        if self.h1_streaming_headers_sent {
            return Ok(());
        }
        if self.rsp_started {
            return Err(std::io::Error::other(
                "response head was only partly written",
            ));
        }

        self.prepare_h1_streaming()?;
        let head = self.response_head();

        self.rsp_started = true;
        self.stream.write_all(&head).await?;
        self.stream.flush().await?;
        self.h1_streaming_headers_sent = true;
        Ok(())
    }

    /// Async body send. Only an unknown length over HTTP/1.1 uses chunk framing.
    async fn send_h1_data_async(&mut self, data: &[u8], last: bool) -> std::io::Result<()> {
        use core::fmt::Write as _;
        use tokio::io::AsyncWriteExt;

        if self.sent {
            return Err(std::io::Error::other("response already sent"));
        }
        if !self.h1_streaming {
            return Err(std::io::Error::other(
                "start_h1_streaming() must be called before send_h1_data()",
            ));
        }
        if !self.h1_streaming_headers_sent {
            return Err(std::io::Error::other("streaming headers not sent"));
        }

        let remaining = self.remaining_after_chunk(data.len(), last)?;
        let chunked = self.h1_stream_body == StreamBody::Chunked;
        if !data.is_empty() && self.h1_stream_body != StreamBody::Empty {
            if chunked {
                let mut s = heapless::String::<32>::new();
                write!(&mut s, "{:X}\r\n", data.len()).map_err(std::io::Error::other)?;
                self.stream.write_all(s.as_bytes()).await?;
            }
            self.stream.write_all(data).await?;
            if chunked {
                self.stream.write_all(b"\r\n").await?;
            }
        }
        if last && chunked {
            self.stream.write_all(b"0\r\n\r\n").await?;
        }
        self.stream.flush().await?;
        self.h1_streaming_remaining = remaining;
        if last {
            self.sent = true;
        }

        Ok(())
    }
}

#[cfg(feature = "net-ws-server")]
#[async_trait::async_trait(?Send)]
impl crate::network::http::session::WsSessionAsync for H1SessionAsync<'_> {
    #[inline]
    fn is_ws(&self) -> bool {
        self.is_ws
    }

    /// Answer a WebSocket upgrade with `101`. A request that is not one (a GET
    /// with `Upgrade: websocket`, a `Connection: upgrade` token, a key and
    /// version 13) gets a `400` that closes the connection, and an error, as
    /// the sync `ws_accept` does.
    async fn ws_accept_async(&mut self) -> std::io::Result<()> {
        use crate::network::http::ws;

        if !ws::is_h1_ws_upgrade(&self.method, &self.req_headers) {
            if !self.rsp_started {
                self.reset_response();
                self.keep_alive = false;
                self.status_code(http::StatusCode::BAD_REQUEST);
                self.eom_async().await?;
            }
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "not a WebSocket upgrade request",
            ));
        }

        let key = self
            .req_headers
            .get("sec-websocket-key")
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| std::io::Error::other("missing sec-websocket-key"))?;

        let accept = ws::sec_websocket_accept(key)?;
        // You already have response builder primitives; simplest:
        self.status_code(http::StatusCode::SWITCHING_PROTOCOLS);
        self.header(
            http::header::UPGRADE,
            http::HeaderValue::from_static("websocket"),
        )?;
        self.header(
            http::header::CONNECTION,
            http::HeaderValue::from_static("Upgrade"),
        )?;
        self.header(
            http::header::SEC_WEBSOCKET_ACCEPT,
            http::HeaderValue::from_str(&accept).map_err(std::io::Error::other)?,
        )?;
        // Echo exactly one offered subprotocol; browsers reject a list or none.
        if let Some(protocol) = ws::select_subprotocol(&self.req_headers) {
            self.header(http::header::SEC_WEBSOCKET_PROTOCOL, protocol)?;
        }

        // End response headers with empty body
        self.body(bytes::Bytes::new());
        self.eom_async().await?;

        self.is_ws = true;
        Ok(())
    }

    async fn ws_read_async(&mut self) -> std::io::Result<(ws::OpCode, bytes::Bytes, bool)> {
        use crate::network::http::ws;
        if !self.is_ws {
            return Err(std::io::Error::other(
                "ws_read_async before ws_accept_async",
            ));
        }
        ws::ws_read_frame(
            &mut self.stream,
            &mut self.ws_scratch,
            crate::network::http::session::MAX_WS_FRAME_BYTES,
            self.ws_frame_timeout,
        )
        .await
    }

    async fn ws_write_async(
        &mut self,
        op: ws::OpCode,
        payload: bytes::Bytes,
        fin: bool,
    ) -> std::io::Result<()> {
        use crate::network::http::ws;
        if !self.is_ws {
            return Err(std::io::Error::other(
                "ws_write_async before ws_accept_async",
            ));
        }
        ws::ws_write_to_io(&mut self.stream, op, payload, fin).await
    }

    async fn ws_close_async(&mut self, reason: Option<bytes::Bytes>) -> std::io::Result<()> {
        use crate::network::http::ws;
        // Same payload as the sync ws_close: normal closure plus an optional UTF-8 reason.
        let reason = reason.unwrap_or_default();
        if reason.len() > 123 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "close reason too long",
            ));
        }
        let reason = std::str::from_utf8(&reason).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "close reason not utf8")
        })?;
        let payload = ws::close_payload(1000, reason);
        let _ = self.ws_write_async(ws::OpCode::Close, payload, true).await;
        Ok(())
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/network/http/h1_session_async_tests.rs"]
mod tests;
