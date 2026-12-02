use crate::network::http::session::{BlockingSession, H1Streaming, Session};
use bytes::{Buf, BytesMut};
use http::{HeaderName, HeaderValue};
use std::io::{self, Read, Write};
use std::net::IpAddr;
use std::str::FromStr;

#[cfg(feature = "net-ws-server")]
use crate::network::http::ws;

const HTTP11: &[u8] = b"HTTP/1.1 ";
const CRLF: &[u8] = b"\r\n";

pub(crate) const BUF_LEN: usize = 8 * 4096;
pub(crate) const MAX_HEADERS: usize = 32;
pub(crate) const MAX_REQUEST_HEADER_LEN: usize = 64 * 1024;
/// A connection buffer that grew past this for one large request or
/// response is swapped for a `BUF_LEN` one before the next request, so an
/// idle keep-alive connection does not hold on to it.
pub(crate) const MAX_KEPT_BUF_LEN: usize = 4 * BUF_LEN;

/// Swap `buf` for a fresh `BUF_LEN` buffer holding the same bytes when
/// `capacity`, its size before any of it was consumed, passed
/// `MAX_KEPT_BUF_LEN` and few bytes are left to copy.
pub(crate) fn shrink_buf(buf: &mut BytesMut, capacity: usize) {
    if capacity > MAX_KEPT_BUF_LEN && buf.len() <= BUF_LEN {
        let mut fresh = BytesMut::with_capacity(BUF_LEN);
        fresh.extend_from_slice(buf);
        *buf = fresh;
    }
}

const H1_400_RESPONSE: &[u8] =
    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const H1_431_RESPONSE: &[u8] = b"HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const H1_501_RESPONSE: &[u8] =
    b"HTTP/1.1 501 Not Implemented\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

/// A request the server answers itself, with a whole `response` that closes
/// the connection, instead of passing it to the handler.
#[derive(Debug)]
pub(crate) struct Rejected {
    response: &'static [u8],
    reason: String,
}

impl Rejected {
    fn error(response: &'static [u8], reason: impl Into<String>) -> io::Error {
        io::Error::new(
            io::ErrorKind::InvalidData,
            Self {
                response,
                reason: reason.into(),
            },
        )
    }

    /// The response to send if `error` rejects a request.
    pub(crate) fn response(error: &io::Error) -> Option<&'static [u8]> {
        error
            .get_ref()?
            .downcast_ref::<Self>()
            .map(|rejected| rejected.response)
    }
}

impl std::fmt::Display for Rejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.reason)
    }
}

impl std::error::Error for Rejected {}

fn bad_request(reason: impl Into<String>) -> io::Error {
    Rejected::error(H1_400_RESPONSE, reason)
}

/// RFC 9110 `token`, as a header name must be.
fn is_token(name: &[u8]) -> bool {
    !name.is_empty()
        && name
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

/// A header value as `HeaderValue` accepts it: no control bytes but HTAB, so
/// no CR, LF or NUL that could end the header line early.
fn is_field_value(value: &[u8]) -> bool {
    value
        .iter()
        .all(|&b| b == b'\t' || (b >= 0x20 && b != 0x7f))
}

#[cfg(feature = "net-ws-server")]
#[inline]
fn drain_nb<W: Write + ?Sized>(w: &mut W, buf: &mut BytesMut) -> io::Result<()> {
    use std::io::ErrorKind;

    while !buf.is_empty() {
        match w.write(&buf[..]) {
            Ok(0) => {
                return Err(io::Error::new(
                    ErrorKind::WriteZero,
                    "drain_nb: write returned 0",
                ));
            }
            Ok(n) => {
                // advance readable window
                buf.advance(n);
            }
            Err(ref e) if e.kind() == ErrorKind::WouldBlock => {
                may::coroutine::yield_now();
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Write `parts` back to back, retrying short writes; yields to may on WouldBlock.
fn write_parts<W: Write + ?Sized>(w: &mut W, parts: &[&[u8]]) -> io::Result<()> {
    use std::io::{ErrorKind, IoSlice};

    let (mut part, mut off) = (0, 0);
    while part < parts.len() {
        if off == parts[part].len() {
            part += 1;
            off = 0;
            continue;
        }
        let mut slices = [IoSlice::new(&[]); 6];
        slices[0] = IoSlice::new(&parts[part][off..]);
        let mut count = 1;
        for rest in &parts[part + 1..] {
            if count == slices.len() {
                break;
            }
            if !rest.is_empty() {
                slices[count] = IoSlice::new(rest);
                count += 1;
            }
        }
        match w.write_vectored(&slices[..count]) {
            Ok(0) => {
                return Err(io::Error::new(
                    ErrorKind::WriteZero,
                    "h1 response write returned 0",
                ));
            }
            Ok(mut n) => {
                while n > 0 {
                    let left = parts[part].len() - off;
                    if n < left {
                        off += n;
                        n = 0;
                    } else {
                        n -= left;
                        part += 1;
                        off = 0;
                    }
                }
            }
            Err(ref e) if e.kind() == ErrorKind::WouldBlock => may::coroutine::yield_now(),
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// What the staged response headers say about framing and the connection.
#[derive(Clone, Copy, Default)]
struct Framing {
    // Content-Length header value
    length: Option<u64>,
    // a Transfer-Encoding header: the handler frames the body itself
    chunked: bool,
    // a Connection header was staged
    connection: bool,
    // ... and it holds the `close` option
    close: bool,
}

/// How a streamed response body ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StreamBody {
    /// This many bytes of a known length are still owed.
    Length(u64),
    /// The handler writes the chunked framing, terminator included.
    Chunked,
    /// No length is known, so only closing the connection ends the body.
    UntilClose,
    /// The response has no body (HEAD, 1xx, 204, 304); data is dropped.
    Empty,
}

/// Where the response to the current request stands.
#[derive(Clone, Copy)]
enum Rsp {
    /// Being staged in status_buf/rsp_buf; nothing written yet. Header lines
    /// start at `rsp_start`, and body bytes at `body_at` once `body()` ran.
    Staging {
        body_at: Option<usize>,
        framing: Framing,
    },
    /// Headers are on the wire; `close` once the response ends.
    Streaming { body: StreamBody, close: bool },
    /// A write failed after part of the response may have reached the client.
    Broken,
    /// Completely written or queued; `close` when the connection must close after it.
    Done { close: bool },
    /// The connection switched to WebSocket. Matched everywhere, but only
    /// `ws_accept` builds it.
    #[cfg_attr(not(feature = "net-ws-server"), allow(dead_code))]
    Upgraded,
}

/// Whether a connection can carry another request once the handler returned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Settled {
    /// The response is complete and the connection stays open.
    Reuse,
    /// The response is complete, but it must be the last one.
    Close,
    /// Part of the response is on the wire and it cannot be completed; the
    /// connection must be dropped without a clean close.
    Abort,
}

/// The parts of a response head that `eom` and `start_h1_streaming` add.
struct Head {
    // rsp_buf offset where the staged header lines end
    head_end: usize,
    // header lines the server adds: Content-Length and Connection
    extra: heapless::String<64>,
    body: StreamBody,
    close: bool,
}

/// The connection an [`H1Session`] reads from and writes to, whatever its
/// transport (plain TCP, TLS, or a test stream).
pub(crate) trait H1Io: Read + Write {}

impl<T: Read + Write> H1Io for T {}

/// One request on the `may` HTTP/1.1 server (`start_h1`, `start_h1_tls`).
pub struct H1Session<'a> {
    peer_addr: &'a IpAddr,
    method: Option<String>,
    // the raw request target, query included
    path: String,
    version: Option<u8>,
    headers: Vec<(HeaderName, HeaderValue)>,
    // the request may be followed by another on this connection
    keep_alive: bool,
    // response status code, 0 until one is set
    status: u16,
    // request buffer
    req_buf: &'a mut BytesMut,
    // request body size parsed from Content-Length
    content_length: usize,
    // length of response headers (those you append with header/header_str)
    rsp_headers_len: usize,
    // buffer for response (your headers + blank line + body) OR ws send queue after upgrade
    rsp_buf: &'a mut BytesMut,
    // stream to write to
    stream: &'a mut dyn H1Io,
    // status line + Server + Date + CRLF (tiny, on-stack); empty until a status is set
    status_buf: heapless::Vec<u8, 192>,
    // state of this request's response
    rsp: Rsp,
    // rsp_buf bytes queued by earlier complete responses
    rsp_start: usize,
    // req_body_async already returned the body
    req_body_taken: bool,
}

#[async_trait::async_trait(?Send)]
impl Session for H1Session<'_> {
    #[inline]
    fn peer_addr(&self) -> &IpAddr {
        self.peer_addr
    }

    /// The authority of an absolute-form or CONNECT target, which RFC 9112
    /// §3.2.2 puts before Host, else the Host header.
    #[inline]
    fn req_host(&self) -> Option<(String, Option<u16>)> {
        use super::server::parse_authority;
        if matches!(self.method.as_deref(), Some("CONNECT"))
            && let Some(a) = parse_authority(self.path.trim())
        {
            return Some(a);
        }
        if let Some((scheme, rest)) = self.path.split_once("://")
            && (scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https"))
        {
            let auth_end = rest.find(['/', '?']).unwrap_or(rest.len());
            if let Some(a) = parse_authority(rest[..auth_end].trim()) {
                return Some(a);
            }
        }
        self.headers
            .iter()
            .find(|(name, _)| name == http::header::HOST)
            .and_then(|(_, value)| value.to_str().ok())
            .and_then(|host| parse_authority(host.trim()))
    }

    #[inline]
    fn req_method(&self) -> http::Method {
        if let Some(str) = self.method.as_deref() {
            return http::Method::from_str(str).unwrap_or_default();
        }
        http::Method::GET
    }

    #[inline]
    fn req_method_str(&self) -> Option<&str> {
        self.method.as_deref()
    }

    /// The path without its query, as the other sessions return it.
    #[inline]
    fn req_path(&self) -> String {
        target_path(&self.path).to_owned()
    }

    #[inline]
    fn req_path_bytes(&self) -> &[u8] {
        target_path(&self.path).as_bytes()
    }

    #[inline]
    fn req_query(&self) -> String {
        if let Some((_, query)) = self.path.split_once('?') {
            return query.to_string();
        }
        String::new()
    }

    #[inline]
    fn req_http_version(&self) -> http::Version {
        match self.version {
            Some(1) => http::Version::HTTP_11,
            Some(0) => http::Version::HTTP_10,
            _ => http::Version::HTTP_09,
        }
    }

    #[inline]
    fn req_headers(&self) -> http::HeaderMap {
        let mut map = http::HeaderMap::new();
        for (name, value) in self.headers.iter() {
            map.append(name.clone(), value.clone());
        }
        map
    }

    #[inline]
    fn req_header(&self, header: &http::HeaderName) -> Option<http::HeaderValue> {
        for (name, value) in self.headers.iter() {
            if name == header {
                return Some(value.clone());
            }
        }
        None
    }

    /// The whole body in one call, as `req_body` reads it, then `None`.
    #[inline]
    async fn req_body_async(
        &mut self,
        timeout: std::time::Duration,
    ) -> Option<std::io::Result<bytes::Bytes>> {
        if std::mem::replace(&mut self.req_body_taken, true) {
            return None;
        }
        Some(self.req_body(timeout).map(bytes::Bytes::copy_from_slice))
    }

    // build only the status + fixed headers into tiny status_buf
    #[inline]
    fn status_code(&mut self, status: http::StatusCode) -> &mut Self {
        const SERVER_NAME: &str =
            concat!("\r\nServer: Sib ", env!("SIB_BUILD_VERSION"), "\r\nDate: ");

        self.status = status.as_u16();
        self.status_buf.clear();
        self.status_buf.extend_from_slice(HTTP11).ok();
        self.status_buf
            .extend_from_slice(status.as_str().as_bytes())
            .ok();
        self.status_buf.extend_from_slice(b" ").ok();
        if let Some(reason) = status.canonical_reason() {
            self.status_buf.extend_from_slice(reason.as_bytes()).ok();
        }
        self.status_buf
            .extend_from_slice(SERVER_NAME.as_bytes())
            .ok();
        self.status_buf
            .extend_from_slice(&crate::network::http::date::current_date_bytes())
            .ok();
        self.status_buf.extend_from_slice(CRLF).ok();
        self
    }

    // headers go straight into rsp_buf
    #[inline]
    fn header(&mut self, name: HeaderName, value: HeaderValue) -> std::io::Result<&mut Self> {
        self.stage_header(name.as_str(), value.as_bytes())?;
        Ok(self)
    }

    #[inline]
    fn header_str(&mut self, name: &str, value: &str) -> std::io::Result<&mut Self> {
        self.stage_header(name, value.as_bytes())?;
        Ok(self)
    }

    #[inline]
    fn headers(&mut self, headers: &http::HeaderMap) -> std::io::Result<&mut Self> {
        for (k, v) in headers {
            self.header(k.clone(), v.clone())?;
        }
        Ok(self)
    }

    #[inline]
    fn headers_str(&mut self, header_val: &[(&str, &str)]) -> std::io::Result<&mut Self> {
        for (name, value) in header_val {
            self.header_str(name, value)?;
        }
        Ok(self)
    }

    // If body is called before status, synthesize 200 OK once.
    #[inline]
    fn body(&mut self, body: bytes::Bytes) -> &mut Self {
        // Once the response started, staged bytes would leak into the next one.
        let Rsp::Staging { body_at, framing } = self.rsp else {
            return self;
        };
        if self.status_buf.is_empty() {
            self.status_code(http::StatusCode::OK);
        }
        if body_at.is_none() {
            self.rsp = Rsp::Staging {
                body_at: Some(self.rsp_buf.len()),
                framing,
            };
        }
        self.rsp_buf.extend_from_slice(&body);
        self
    }

    /// Completes at once: `eom` writes the response, yielding the coroutine
    /// while the socket is not writable.
    #[inline]
    async fn eom_async(&mut self) -> std::io::Result<()> {
        self.eom()
    }
}

impl BlockingSession for H1Session<'_> {
    #[inline]
    fn req_body(&mut self, timeout: std::time::Duration) -> io::Result<&[u8]> {
        let content_length = self.content_length;
        if content_length == 0 {
            return Ok(&[]);
        }

        if self.req_buf.len() >= content_length {
            return Ok(&self.req_buf[..content_length]);
        }

        // Grow with the bytes that arrive, not the declared length.
        const READ_WINDOW: usize = 64 * 1024;
        self.req_buf
            .reserve((content_length - self.req_buf.len()).min(READ_WINDOW));

        // A timeout too large to add to the clock means no deadline.
        let deadline = std::time::Instant::now().checked_add(timeout);

        while self.req_buf.len() < content_length {
            if deadline.is_some_and(|deadline| std::time::Instant::now() > deadline) {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "body read timed out",
                ));
            }

            // Read into zeroed bytes: a `&mut [u8]` over the spare capacity
            // would be uninitialised memory, which `Read` may not be given.
            let filled = self.req_buf.len();
            let window = (content_length - filled).min(READ_WINDOW);
            self.req_buf.resize(filled + window, 0);
            let result = self.stream.read(&mut self.req_buf[filled..]);
            let n = result.as_ref().map_or(0, |n| *n);
            self.req_buf.truncate(filled + n);

            match result {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "connection closed before body fully read",
                    ));
                }
                Ok(_) => {}
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                    may::coroutine::yield_now();
                }
                Err(e) => return Err(e),
            }

            if self.req_buf.len().is_multiple_of(1024) {
                may::coroutine::yield_now();
            }
        }

        Ok(&self.req_buf[..content_length])
    }

    #[inline]
    fn write_all_eom(&mut self, status: &[u8]) -> std::io::Result<()> {
        if !matches!(self.rsp, Rsp::Staging { .. }) {
            return Err(std::io::Error::other("response already started"));
        }
        let status = http::StatusCode::from_bytes(status)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
        self.status_code(status).eom()
    }

    /// Send the staged response in one vectored write, after any responses
    /// queued for earlier pipelined requests. Without a Content-Length header
    /// one is added for the staged body; a HEAD, 1xx, 204 or 304 response
    /// sends no body.
    #[inline]
    fn eom(&mut self) -> std::io::Result<()> {
        let (body_at, framing) = match self.rsp {
            Rsp::Staging { body_at, framing } => (body_at, framing),
            // In streaming mode headers and body were already flushed.
            Rsp::Streaming { .. } => return self.finish_stream(),
            Rsp::Done { .. } => return Ok(()),
            Rsp::Broken | Rsp::Upgraded => {
                return Err(std::io::Error::other("response can no longer be completed"));
            }
        };

        if self.status_buf.is_empty() {
            // default 200 if nothing set yet
            self.status_code(http::StatusCode::OK);
        }

        let head = self.finish_head(body_at, framing, false)?;
        self.flush_response(&head)?;
        self.rsp = Rsp::Done { close: head.close };
        Ok(())
    }
}

impl H1Streaming for H1Session<'_> {
    /// Send the head now; the body follows with `send_h1_data`. Without a
    /// Content-Length or Transfer-Encoding header the body ends when the
    /// connection closes. A response that has no body (HEAD, 1xx, 204, 304)
    /// drops the data it is given.
    fn start_h1_streaming(&mut self) -> std::io::Result<()> {
        let Rsp::Staging { body_at, framing } = self.rsp else {
            return Err(std::io::Error::other(
                "start_h1_streaming called after the response started",
            ));
        };

        if self.status_buf.is_empty() {
            // If caller forgot, keep your safety net:
            self.status_code(http::StatusCode::OK);
        }

        let head = self.finish_head(body_at, framing, true)?;
        self.flush_response(&head)?;
        self.rsp = Rsp::Streaming {
            body: head.body,
            close: head.close,
        };
        Ok(())
    }

    fn send_h1_data(&mut self, chunk: &[u8], end_stream: bool) -> std::io::Result<()> {
        let Rsp::Streaming { body, close } = self.rsp else {
            // Safer to fail fast instead of implicitly starting:
            return Err(std::io::Error::other(
                "send_h1_data called before start_h1_streaming",
            ));
        };

        let body = match body {
            StreamBody::Empty => body,
            StreamBody::Length(left) => {
                let len = chunk.len() as u64;
                if len > left {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "stream exceeds Content-Length",
                    ));
                }
                write_parts(self.stream, &[chunk])?;
                StreamBody::Length(left - len)
            }
            StreamBody::Chunked | StreamBody::UntilClose => {
                write_parts(self.stream, &[chunk])?;
                body
            }
        };
        self.rsp = Rsp::Streaming { body, close };

        if end_stream {
            // end of response; ready for next request on keep-alive
            self.finish_stream()?;
        }

        Ok(())
    }
}

#[cfg(feature = "net-ws-server")]
impl crate::network::http::session::WsSession for H1Session<'_> {
    #[inline]
    fn is_ws(&self) -> bool {
        ws::is_h1_ws_upgrade(&self.req_method(), &self.req_headers())
    }

    /// Answer a WebSocket upgrade with `101`. A request that is not one gets a
    /// `400` that closes the connection, and an error, so the handler does not
    /// go on to read frames from it.
    #[inline]
    fn ws_accept(&mut self) -> std::io::Result<()> {
        if !matches!(self.rsp, Rsp::Staging { .. }) {
            return Err(std::io::Error::other(
                "ws_accept after the response started",
            ));
        }
        let headers = self.req_headers();
        let key = match headers.get("sec-websocket-key") {
            // A body would be read as frames, so an upgrade has none.
            Some(key)
                if self.content_length == 0
                    && ws::is_h1_ws_upgrade(&self.req_method(), &headers) =>
            {
                key
            }
            _ => {
                self.rsp_buf.truncate(self.rsp_start);
                self.rsp_headers_len = 0;
                self.rsp = Rsp::Staging {
                    body_at: None,
                    framing: Framing::default(),
                };
                self.status_code(http::StatusCode::BAD_REQUEST)
                    .header_str("Connection", "close")?
                    .header_str("Content-Length", "0")?
                    .eom()?;
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "not a WebSocket upgrade request",
                ));
            }
        };

        let key_str = key.to_str().map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "bad sec-websocket-key")
        })?;

        let accept = ws::sec_websocket_accept(key_str)?;

        // Complete handshake (101)
        let mut resp = format!(
            "HTTP/1.1 101 Switching Protocols\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Accept: {accept}\r\n"
        );

        // Echo exactly one offered subprotocol; browsers reject a list.
        if let Some(protocol) = ws::select_subprotocol(&headers)
            && let Ok(protocol) = protocol.to_str()
        {
            resp.push_str("Sec-WebSocket-Protocol: ");
            resp.push_str(protocol);
            resp.push_str("\r\n");
        }

        resp.push_str("\r\n");
        // Earlier pipelined responses go first; a failed write leaves a partial 101.
        self.rsp = Rsp::Broken;
        write_parts(
            self.stream,
            &[&self.rsp_buf[..self.rsp_start], resp.as_bytes()],
        )?;

        // After upgrade, switch to WS mode with clean buffers/state. Bytes
        // read past the handshake are the first frames, as H1SessionAsync
        // keeps them too (ws_seed).
        self.rsp = Rsp::Upgraded;
        self.rsp_buf.clear();
        self.rsp_start = 0;
        self.status_buf.clear();
        self.rsp_headers_len = 0;

        Ok(())
    }

    #[inline]
    fn ws_read(&mut self) -> std::io::Result<(ws::OpCode, bytes::Bytes, bool)> {
        use crate::network::http::session::MAX_WS_FRAME_BYTES;
        const MAX_BUFFERED: usize = MAX_WS_FRAME_BYTES + 64 * 1024;
        self.ensure_upgraded()?;

        loop {
            // Try parse from already-buffered bytes
            let frame = ws::try_parse_frame(self.req_buf, MAX_WS_FRAME_BYTES).map_err(|error| {
                // The sync server only hard-closes on ConnectionAborted.
                // A WebSocket protocol error must not resume HTTP processing.
                io::Error::new(io::ErrorKind::ConnectionAborted, error)
            })?;
            if let Some(frame) = frame {
                return Ok((frame.op, frame.payload, frame.fin));
            }

            // Cap buffered junk
            if self.req_buf.len() > MAX_BUFFERED {
                return Err(std::io::Error::other("ws buffered data too large"));
            }

            // WouldBlock => yield and try again
            match crate::network::http::h1_server::read(self.stream, self.req_buf) {
                Ok(true) => {}
                Ok(false) => may::coroutine::yield_now(),
                // io_timeout bounds a stalled frame, not an idle connection between messages.
                Err(e) if e.kind() == io::ErrorKind::TimedOut && self.req_buf.is_empty() => {}
                Err(e) => return Err(e),
            }
        }
    }

    #[inline]
    fn ws_write(
        &mut self,
        code: ws::OpCode,
        payload: &bytes::Bytes,
        fin: bool,
    ) -> std::io::Result<()> {
        self.ensure_upgraded()?;
        // Server-to-client: unmasked frames
        let frame = ws::encode_frame(code, payload, fin, None);

        // Queue then drain (keeps your nonblocking + may yield behavior)
        self.rsp_buf.extend_from_slice(&frame);

        drain_nb(self.stream, self.rsp_buf)
    }

    #[inline]
    fn ws_close(&mut self, reason: Option<&bytes::Bytes>) -> std::io::Result<()> {
        self.ensure_upgraded()?;
        // RFC 6455 §5.5.1 — Close frame payload: 2-byte code + UTF-8 reason (optional)
        let mut payload = [0u8; 2 + 123]; // max 125 total (control frame limit)
        payload[..2].copy_from_slice(&1000u16.to_be_bytes()); // normal closure

        let rlen = reason.map(|r| r.len()).unwrap_or(0);
        if rlen > 123 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "close reason too long",
            ));
        }

        if let Some(r) = reason {
            // RFC requires UTF-8 for reason string
            if std::str::from_utf8(r).is_err() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "close reason not utf8",
                ));
            }
            payload[2..2 + rlen].copy_from_slice(r);
        }

        let total = 2 + rlen;

        // Build the WS frame header (FIN | CLOSE opcode)
        let mut hdr = [0u8; 4];
        hdr[0] = 0x88; // FIN + opcode = Close (0x8)
        hdr[1] = (total as u8) & 0x7F; // MASK=0, always <126

        self.rsp_buf.extend_from_slice(&hdr[..2]);
        self.rsp_buf.extend_from_slice(&payload[..total]);

        drain_nb(self.stream, self.rsp_buf)
    }
}

impl H1Session<'_> {
    #[inline]
    pub(crate) fn finish_request(&mut self) -> io::Result<bool> {
        if self.content_length == 0 {
            return Ok(false);
        }

        if self.req_buf.len() < self.content_length {
            return Ok(true);
        }

        // The body may have grown the buffer; measure before consuming it.
        let capacity = self.req_buf.capacity();
        self.req_buf.advance(self.content_length);
        self.content_length = 0;
        shrink_buf(self.req_buf, capacity);
        Ok(false)
    }

    /// Called after the handler returned. Drops a response it left unfinished,
    /// queues a `500` that closes the connection if nothing reached the
    /// client, and says whether the connection can carry another request.
    /// `failed`: the handler returned an error.
    pub(crate) fn settle(&mut self, failed: bool) -> Settled {
        match self.rsp {
            Rsp::Done { close: false } => Settled::Reuse,
            // A WebSocket connection never returns to HTTP parsing.
            Rsp::Done { close: true } | Rsp::Upgraded => Settled::Close,
            // Every byte of the body went out, even if the handler did not say so.
            Rsp::Streaming {
                body: StreamBody::Length(0) | StreamBody::Empty,
                close,
            } => {
                self.rsp = Rsp::Done { close };
                if close {
                    Settled::Close
                } else {
                    Settled::Reuse
                }
            }
            // Closing is what ends this body, so a clean close would pass off
            // a failed handler's partial body as complete.
            Rsp::Streaming {
                body: StreamBody::UntilClose,
                ..
            } if !failed => Settled::Close,
            // Part of this response is on the wire; nothing may follow it.
            Rsp::Streaming { .. } | Rsp::Broken => {
                self.rsp_buf.clear();
                Settled::Abort
            }
            // Unanswered (handler error or a missing eom): staged headers have no
            // status line yet, so they must never reach the wire. The 500 is
            // complete, so the connection closes cleanly after it.
            Rsp::Staging { .. } => {
                self.rsp_buf.truncate(self.rsp_start);
                self.rsp_buf.extend_from_slice(
                    b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
                self.rsp = Rsp::Done { close: true };
                Settled::Close
            }
        }
    }

    #[cfg(feature = "net-ws-server")]
    fn ensure_upgraded(&self) -> io::Result<()> {
        if matches!(self.rsp, Rsp::Upgraded) {
            Ok(())
        } else {
            Err(io::Error::other("WebSocket used before ws_accept"))
        }
    }

    /// Append a header line to the staged response and note how it frames the
    /// body and whether it closes the connection. A name that is not a token,
    /// or a value with a control byte such as CR or LF, fails with
    /// `InvalidInput`: written as is, it could add header lines of its own.
    fn stage_header(&mut self, name: &str, value: &[u8]) -> io::Result<()> {
        let Rsp::Staging {
            body_at: None,
            mut framing,
        } = self.rsp
        else {
            return Err(io::Error::other(
                "response headers must come before the body and the response",
            ));
        };
        if !is_token(name.as_bytes()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid header name",
            ));
        }
        if !is_field_value(value) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid header value",
            ));
        }
        if self.rsp_headers_len >= MAX_HEADERS {
            return Err(io::Error::new(
                io::ErrorKind::ArgumentListTooLong,
                "too many headers",
            ));
        }
        if name.eq_ignore_ascii_case("content-length") {
            // The length decides where this response ends on a reused
            // connection, so it must be exact.
            let length = parse_length(value).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "invalid Content-Length")
            })?;
            if framing.length.is_some_and(|previous| previous != length) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "conflicting Content-Length headers",
                ));
            }
            framing.length = Some(length);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            framing.chunked = true;
        } else if name.eq_ignore_ascii_case("connection") {
            framing.connection = true;
            framing.close |= has_token(value, b"close");
        }
        self.rsp_buf.extend_from_slice(name.as_bytes());
        self.rsp_buf.extend_from_slice(b": ");
        self.rsp_buf.extend_from_slice(value);
        self.rsp_buf.extend_from_slice(CRLF);
        self.rsp_headers_len += 1;
        self.rsp = Rsp::Staging {
            body_at: None,
            framing,
        };
        Ok(())
    }

    /// Settle the framing of the staged response, as `H1SessionAsync` does:
    ///
    /// - HEAD, 1xx, 204 and 304 responses carry no body. 1xx, 204 and 304
    ///   lose any Content-Length and Transfer-Encoding header; HEAD loses
    ///   Transfer-Encoding and, from `eom`, gets the length of the staged body
    ///   when it has no Content-Length.
    /// - Otherwise `eom` adds the Content-Length of the staged body, or fails
    ///   if a staged one disagrees with it or Transfer-Encoding was staged
    ///   (`check_h1_buffered_framing`). A stream with Transfer-Encoding is
    ///   framed by the handler; one without it or a length ends when the
    ///   connection closes. Content-Length and Transfer-Encoding together fail.
    /// - The connection closes after the response when the request asked for
    ///   that (`Connection: close`, or HTTP/1.0 without keep-alive), when the
    ///   response says `Connection: close`, or when only closing ends the body.
    ///   The response then says `Connection: close`; an HTTP/1.0 client that
    ///   keeps the connection gets `Connection: keep-alive`.
    fn finish_head(
        &mut self,
        body_at: Option<usize>,
        mut framing: Framing,
        streaming: bool,
    ) -> io::Result<Head> {
        use std::fmt::Write as _;

        let status = self.status;
        let no_content = (100..200).contains(&status) || status == 204 || status == 304;
        let mut head_end = body_at.unwrap_or(self.rsp_buf.len());
        let staged_body = (self.rsp_buf.len() - head_end) as u64;
        let mut extra = heapless::String::<64>::new();
        fn too_long<E>(_: E) -> io::Error {
            io::Error::other("response head too long")
        }

        let body = if no_content || self.is_head_request() {
            // Drop the staged body and any framing header that may not be sent.
            self.rsp_buf.truncate(head_end);
            if (no_content && framing.length.is_some()) || framing.chunked {
                let names: &[&[u8]] = if no_content {
                    &[b"content-length", b"transfer-encoding"]
                } else {
                    &[b"transfer-encoding"]
                };
                head_end = self.strip_staged_headers(head_end, names);
                if no_content {
                    framing.length = None;
                }
                framing.chunked = false;
            }
            // A HEAD response describes the GET response: give its length.
            if !no_content && !streaming && framing.length.is_none() {
                write!(extra, "Content-Length: {staged_body}\r\n").map_err(too_long)?;
            }
            StreamBody::Empty
        } else if framing.chunked && framing.length.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Content-Length and Transfer-Encoding together",
            ));
        } else if !streaming {
            crate::network::http::session::check_h1_buffered_framing(
                framing.length,
                framing.chunked,
                staged_body,
            )?;
            if framing.length.is_none() {
                write!(extra, "Content-Length: {staged_body}\r\n").map_err(too_long)?;
            }
            StreamBody::Length(0)
        } else if framing.chunked {
            StreamBody::Chunked
        } else if let Some(length) = framing.length {
            let remaining = length.checked_sub(staged_body).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "body is longer than its Content-Length",
                )
            })?;
            StreamBody::Length(remaining)
        } else {
            StreamBody::UntilClose
        };

        let close = !self.keep_alive || framing.close || body == StreamBody::UntilClose;
        if close && !framing.close {
            extra.push_str("Connection: close\r\n").map_err(too_long)?;
        } else if !close && self.version == Some(0) && !framing.connection {
            extra
                .push_str("Connection: keep-alive\r\n")
                .map_err(too_long)?;
        }
        Ok(Head {
            head_end,
            extra,
            body,
            close,
        })
    }

    fn is_head_request(&self) -> bool {
        self.method.as_deref() == Some("HEAD")
    }

    /// Remove the staged header lines named in `names` (lowercase) and return
    /// where the staged headers now end. Only for a response without a body.
    fn strip_staged_headers(&mut self, head_end: usize, names: &[&[u8]]) -> usize {
        let staged = self.rsp_buf[self.rsp_start..head_end].to_vec();
        self.rsp_buf.truncate(self.rsp_start);
        let mut rest = staged.as_slice();
        while !rest.is_empty() {
            let len = rest
                .windows(CRLF.len())
                .position(|w| w == CRLF)
                .map_or(rest.len(), |at| at + CRLF.len());
            let (line, tail) = rest.split_at(len);
            rest = tail;
            let name = line
                .split(|&b| b == b':')
                .next()
                .unwrap_or_default()
                .trim_ascii();
            if names.iter().any(|n| name.eq_ignore_ascii_case(n)) {
                self.rsp_headers_len = self.rsp_headers_len.saturating_sub(1);
            } else {
                self.rsp_buf.extend_from_slice(line);
            }
        }
        self.rsp_buf.len()
    }

    /// Write responses queued by earlier requests, then this response's status
    /// line, staged headers, the server's own headers, the blank line and the
    /// staged body, in that order. Until the write completes, a failure leaves
    /// a partial response on the wire.
    fn flush_response(&mut self, head: &Head) -> io::Result<()> {
        self.rsp = Rsp::Broken;
        let (queued, staged) = self.rsp_buf.split_at(self.rsp_start);
        let (headers, body) = staged.split_at(head.head_end - self.rsp_start);
        write_parts(
            self.stream,
            &[
                queued,
                &self.status_buf,
                headers,
                head.extra.as_bytes(),
                CRLF,
                body,
            ],
        )?;
        self.rsp_buf.clear();
        self.rsp_start = 0;
        self.status_buf.clear();
        self.rsp_headers_len = 0;
        Ok(())
    }

    /// End a streamed body: a known length must be complete, and an unframed
    /// body can only be ended by closing the connection.
    fn finish_stream(&mut self) -> io::Result<()> {
        let Rsp::Streaming { body, close } = self.rsp else {
            return Ok(());
        };
        self.rsp = match body {
            StreamBody::Length(0) | StreamBody::Chunked | StreamBody::Empty => Rsp::Done { close },
            StreamBody::Length(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "stream ended before Content-Length",
                ));
            }
            StreamBody::UntilClose => Rsp::Done { close: true },
        };
        Ok(())
    }
}

/// The path of a request target without its query: origin-form `/a?x` gives
/// `/a`, and absolute-form `http://host/a?x` gives `/a`, as `http::Uri::path`
/// does for the other sessions. Other forms (`*`, CONNECT's authority) are
/// returned as they are.
fn target_path(target: &str) -> &str {
    let path = target.split_once('?').map_or(target, |(path, _)| path);
    if path.starts_with('/') {
        return path;
    }
    if let Some((scheme, rest)) = path.split_once("://")
        && (scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https"))
    {
        return rest.find('/').map_or("/", |at| &rest[at..]);
    }
    path
}

/// Whether a comma-separated header value holds `token`, ignoring case.
fn has_token(value: &[u8], token: &[u8]) -> bool {
    value
        .split(|&b| b == b',')
        .any(|item| item.trim_ascii().eq_ignore_ascii_case(token))
}

/// A decimal length, digits only around optional spaces or tabs.
fn parse_length(value: &[u8]) -> Option<u64> {
    let value = value.trim_ascii();
    if value.is_empty() || !value.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(value).ok()?.parse().ok()
}

/// Parse the next buffered request, with the default body limit.
pub fn new_session<'a, S>(
    stream: &'a mut S,
    peer_addr: &'a IpAddr,
    req_buf: &'a mut BytesMut,
    rsp_buf: &'a mut BytesMut,
) -> io::Result<Option<H1Session<'a>>>
where
    S: Read + Write,
{
    new_session_with_limit(
        stream,
        peer_addr,
        req_buf,
        rsp_buf,
        crate::network::http::session::DEFAULT_MAX_REQUEST_BODY_BYTES,
    )
}

/// Parse the next buffered request. A `Content-Length` over
/// `max_request_body_bytes` fails with [`RequestBodyTooLarge`]. A request the
/// server must answer itself (malformed, a head too large, a Transfer-Encoding,
/// a missing, repeated or invalid Host) fails with an `InvalidData` error
/// that carries the 400, 431 or 501 response the server sends for it.
///
/// [`RequestBodyTooLarge`]: crate::network::http::session::RequestBodyTooLarge
pub fn new_session_with_limit<'a, S>(
    stream: &'a mut S,
    peer_addr: &'a IpAddr,
    req_buf: &'a mut BytesMut,
    rsp_buf: &'a mut BytesMut,
    max_request_body_bytes: usize,
) -> io::Result<Option<H1Session<'a>>>
where
    S: Read + Write,
{
    let mut raw_headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut req = httparse::Request::new(&mut raw_headers);
    let status = match req.parse(req_buf.chunk()) {
        Ok(s) => s,
        Err(httparse::Error::TooManyHeaders) => {
            return Err(Rejected::error(H1_431_RESPONSE, "too many request headers"));
        }
        Err(e) => return Err(bad_request(format!("failed to parse http request: {e}"))),
    };

    let count = match status {
        httparse::Status::Complete(num) if num > MAX_REQUEST_HEADER_LEN => {
            return Err(Rejected::error(
                H1_431_RESPONSE,
                "request header exceeds maximum size",
            ));
        }
        httparse::Status::Complete(num) => num,
        httparse::Status::Partial => {
            // Headers not yet complete: bound how much we will buffer waiting for the
            // terminating CRLFCRLF, so a slowloris cannot grow req_buf without limit.
            if req_buf.chunk().len() > MAX_REQUEST_HEADER_LEN {
                return Err(Rejected::error(
                    H1_431_RESPONSE,
                    "request header exceeds maximum size",
                ));
            }
            return Ok(None);
        }
    };

    let method = req.method.map(str::to_owned);
    let path = req.path.unwrap_or_default().to_owned();
    let version = req.version;
    // HTTP/1.1 keeps the connection unless asked to close; HTTP/1.0 only when asked to keep it.
    let (mut close, mut keep) = (false, false);
    for h in req
        .headers
        .iter()
        .filter(|h| h.name.eq_ignore_ascii_case("Connection"))
    {
        close |= has_token(h.value, b"close");
        keep |= has_token(h.value, b"keep-alive");
    }
    let keep_alive = !close && (version == Some(1) || keep);
    // Reject Transfer-Encoding: this sync H1 path frames bodies solely by
    // Content-Length and does not decode chunked request bodies. Accepting a
    // request that carries Transfer-Encoding would let its body be re-parsed as a
    // second, pipelined request (request smuggling). See RFC 7230 §3.3.3.
    reject_transfer_encoding(req.headers)?;
    let content_length = parse_content_length(req.headers)?;
    // Bound the declared body size before it can drive an allocation and reject oversized requests at parse time.
    if content_length > max_request_body_bytes {
        return Err(crate::network::http::session::RequestBodyTooLarge {
            limit: max_request_body_bytes,
        }
        .into_io());
    }
    let mut headers = Vec::with_capacity(req.headers.len());
    for h in req.headers.iter() {
        let name = HeaderName::from_bytes(h.name.as_bytes())
            .map_err(|e| bad_request(format!("invalid header name: {e}")))?;
        let value = HeaderValue::from_bytes(h.value)
            .map_err(|e| bad_request(format!("invalid header value: {e}")))?;
        headers.push((name, value));
    }
    check_host(&headers, version)?;
    req_buf.advance(count);

    // reserve rsp_buf
    let rsp_start = rsp_buf.len();
    let rem = rsp_buf.capacity() - rsp_buf.len();
    if rem < 1024 {
        rsp_buf.reserve(BUF_LEN - rem);
    }

    Ok(Some(H1Session {
        peer_addr,
        method,
        path,
        version,
        headers,
        keep_alive,
        status: 0,
        req_buf,
        content_length,
        rsp_headers_len: 0,
        rsp_buf,
        stream,
        status_buf: heapless::Vec::new(),
        rsp: Rsp::Staging {
            body_at: None,
            framing: Framing::default(),
        },
        rsp_start,
        req_body_taken: false,
    }))
}

/// RFC 9112 §3.2: an HTTP/1.1 request needs exactly one Host header, and any
/// request a valid one. It may be empty when the target has no authority.
fn check_host(headers: &[(HeaderName, HeaderValue)], version: Option<u8>) -> io::Result<()> {
    let mut hosts = headers
        .iter()
        .filter(|(name, _)| name == http::header::HOST)
        .map(|(_, value)| value);
    let host = hosts.next();
    if hosts.next().is_some() {
        return Err(bad_request("more than one Host header"));
    }
    match host {
        None if version == Some(1) => Err(bad_request("HTTP/1.1 request without Host")),
        Some(value) => {
            let valid = value.to_str().is_ok_and(|host| {
                host.trim().is_empty()
                    || crate::network::http::server::parse_authority(host).is_some()
            });
            if valid {
                Ok(())
            } else {
                Err(bad_request("invalid Host header"))
            }
        }
        None => Ok(()),
    }
}

/// Reject any request that carries a `Transfer-Encoding` header.
///
/// This server frames request bodies exclusively by `Content-Length`; it does not
/// implement chunked (or any other) transfer-coding on the request side. Silently
/// ignoring `Transfer-Encoding` would leave the chunk framing in the buffer to be
/// misread as a second pipelined request — the classic CL/TE request-smuggling
/// desync. Rejecting is the safe behavior and also covers the TE+CL conflict.
fn reject_transfer_encoding(headers: &[httparse::Header<'_>]) -> io::Result<()> {
    if headers
        .iter()
        .any(|h| h.name.eq_ignore_ascii_case("Transfer-Encoding"))
    {
        // RFC 9112 §6.1: a transfer coding the server does not implement gets a 501.
        return Err(Rejected::error(
            H1_501_RESPONSE,
            "Transfer-Encoding is not supported on requests",
        ));
    }
    Ok(())
}

fn parse_content_length(headers: &[httparse::Header<'_>]) -> io::Result<usize> {
    let mut parsed = None;
    for h in headers
        .iter()
        .filter(|h| h.name.eq_ignore_ascii_case("Content-Length"))
    {
        // Digits only, around optional spaces or tabs: `parse` would also take
        // `+5`, and `str::trim` Unicode spaces, which a proxy may frame differently.
        let value = h.value.trim_ascii();
        if value.is_empty() || !value.iter().all(u8::is_ascii_digit) {
            return Err(bad_request("invalid Content-Length"));
        }
        let len = std::str::from_utf8(value)
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .ok_or_else(|| bad_request("invalid Content-Length"))?;
        if let Some(prev) = parsed
            && prev != len
        {
            return Err(bad_request("conflicting Content-Length headers"));
        }
        parsed = Some(len);
    }
    Ok(parsed.unwrap_or(0))
}
