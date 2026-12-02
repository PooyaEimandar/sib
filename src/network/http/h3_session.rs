use super::h3_server::within;
use crate::network::http::session::{H3Streaming, Session};
use bytes::{Buf, Bytes};
use h3::server::RequestStream;
use h3_quinn::BidiStream;
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode, Version};
use std::{net::IpAddr, str::FromStr, time::Duration};

/// One request stream on the HTTP/3 server (`start_h3_tls`).
pub struct H3Session {
    peer_addr: IpAddr,
    req: http::Request<()>,
    req_body_max_bytes: usize,
    // the body received so far; kept when a read times out, so a retry resumes
    req_body: bytes::BytesMut,
    req_body_done: bool,
    stream: RequestStream<BidiStream<Bytes>, Bytes>,
    res_status: StatusCode,
    resp_headers: HeaderMap,
    resp_body: Bytes,
    response_started: bool,
    // the stream has ended, or has been reset
    finished: bool,
    // longest wait for the peer's flow control on each send
    send_timeout: Option<Duration>,
}

/// One step of reading the request body.
enum BodyStep {
    Chunk(Bytes),
    End,
    Failed(std::io::Error),
    TimedOut,
}

impl Drop for H3Session {
    fn drop(&mut self) {
        // Dropping the stream would end it gracefully, and a body sent without
        // Content-Length would then look complete. Reset it instead.
        if !self.finished {
            self.stream.stop_stream(h3::error::Code::H3_INTERNAL_ERROR);
        }
    }
}

impl H3Session {
    pub fn new(
        peer_addr: IpAddr,
        req: http::Request<()>,
        stream: RequestStream<BidiStream<Bytes>, Bytes>,
    ) -> Self {
        Self {
            peer_addr,
            req,
            req_body_max_bytes: crate::network::http::session::DEFAULT_MAX_REQUEST_BODY_BYTES,
            req_body: bytes::BytesMut::new(),
            req_body_done: false,
            stream,
            res_status: StatusCode::OK,
            resp_headers: HeaderMap::new(),
            resp_body: Bytes::new(),
            response_started: false,
            finished: false,
            send_timeout: None,
        }
    }

    /// Limit the request body `req_body_async` will return.
    pub fn with_max_request_body_bytes(mut self, max: usize) -> Self {
        self.req_body_max_bytes = max;
        self
    }

    /// Bound each send (head, data, finish) that waits for the peer's flow
    /// control (`None`: no bound). On expiry the stream is reset.
    pub(crate) fn with_send_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.send_timeout = timeout;
        self
    }

    /// Run `service` on this stream. A declared body over the limit gets a 413
    /// without calling the service, as does a handler that fails with
    /// [`RequestBodyTooLarge`] before it starts its response, as over HTTP/2.
    ///
    /// [`RequestBodyTooLarge`]: crate::network::http::session::RequestBodyTooLarge
    pub(crate) async fn serve<T: crate::network::http::session::HAsyncService<Self>>(
        mut self,
        service: &T,
    ) {
        use crate::network::http::session::RequestBodyTooLarge;

        if self
            .declared_body_len()
            .is_some_and(|len| len > self.req_body_max_bytes)
        {
            self.send_payload_too_large().await;
            return;
        }
        if let Err(e) = service.call(&mut self).await {
            if RequestBodyTooLarge::is(&e) && !self.response_started {
                self.send_payload_too_large().await;
            } else {
                tracing::error!("h3 service error: {e}");
            }
        }
    }

    fn declared_body_len(&self) -> Option<usize> {
        self.req
            .headers()
            .get(http::header::CONTENT_LENGTH)?
            .to_str()
            .ok()?
            .trim()
            .parse()
            .ok()
    }

    /// Answer 413, end the stream and ask the peer to stop uploading.
    async fn send_payload_too_large(&mut self) {
        self.stream.stop_sending(h3::error::Code::H3_NO_ERROR);
        let mut rsp = http::Response::new(());
        *rsp.status_mut() = StatusCode::PAYLOAD_TOO_LARGE;
        rsp.headers_mut()
            .insert(http::header::CONTENT_LENGTH, HeaderValue::from_static("0"));
        self.response_started = true;
        let sent = within(self.send_timeout, self.stream.send_response(rsp)).await;
        let sent = match self.sent(sent) {
            Ok(()) => {
                let finish = within(self.send_timeout, self.stream.finish()).await;
                self.sent(finish)
            }
            Err(e) => Err(e),
        };
        match sent {
            Ok(()) => self.finished = true,
            Err(e) => tracing::debug!("h3 413 not sent: {e}"),
        }
    }

    /// The outcome of one send on the response stream, run through
    /// `within(self.send_timeout, ..)`. A peer that never grants flow-control
    /// credit (while still answering keep-alives) would otherwise hold the
    /// request, and its connection's session slot, forever; on expiry
    /// (`None`) the stream is reset.
    fn sent<T>(&mut self, sent: Option<Result<T, h3::error::StreamError>>) -> std::io::Result<T> {
        match sent {
            Some(sent) => sent.map_err(|e| std::io::Error::other(e.to_string())),
            None => {
                self.stream
                    .stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
                self.finished = true;
                Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "h3 peer kept its flow-control window shut",
                ))
            }
        }
    }
}

#[async_trait::async_trait(?Send)]
impl Session for H3Session {
    #[inline]
    fn peer_addr(&self) -> &IpAddr {
        &self.peer_addr
    }

    #[inline]
    fn req_host(&self) -> Option<(String, Option<u16>)> {
        // Prefer :authority (exposed as URI authority)
        if let Some(a) = self.req.uri().authority()
            && let Some(x) = super::server::parse_authority(a.as_str())
        {
            return Some(x);
        }
        // Fallback to Host header if a client sent one
        if let Some(hv) = self.req.headers().get(http::header::HOST)
            && let Ok(s) = hv.to_str()
            && let Some(x) = super::server::parse_authority(s.trim())
        {
            return Some(x);
        }
        None
    }

    #[inline]
    fn req_method(&self) -> http::Method {
        self.req.method().clone()
    }

    #[inline]
    fn req_method_str(&self) -> Option<&str> {
        Some(self.req.method().as_str())
    }

    #[inline]
    fn req_path(&self) -> String {
        self.req.uri().path().into()
    }

    #[inline]
    fn req_path_bytes(&self) -> &[u8] {
        self.req.uri().path().as_bytes()
    }

    #[inline]
    fn req_query(&self) -> String {
        self.req.uri().query().unwrap_or("").into()
    }

    #[inline]
    fn req_http_version(&self) -> Version {
        self.req.version()
    }

    #[inline]
    fn req_headers(&self) -> http::HeaderMap {
        self.req.headers().clone()
    }

    #[inline]
    fn req_header(&self, header: &HeaderName) -> Option<http::HeaderValue> {
        self.req.headers().get(header).cloned()
    }

    #[inline]
    async fn req_body_async(&mut self, timeout: Duration) -> Option<std::io::Result<Bytes>> {
        use crate::network::http::session::RequestBodyTooLarge;
        use std::time::Instant;

        // The whole body is returned at once; a later call reports it drained.
        // A timeout is not the end: the bytes so far are kept for a retry.
        if self.req_body_done {
            return None;
        }

        // A timeout too large to add to the clock means no deadline.
        let deadline = Instant::now().checked_add(timeout);
        let limit = self.req_body_max_bytes;
        let declared = self.declared_body_len();
        if declared.is_some_and(|len| len > limit) {
            self.req_body_done = true;
            self.stream
                .stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
            return Some(Err(RequestBodyTooLarge { limit }.into_io()));
        }
        if self.req_body.capacity() == 0 {
            // Size from the declared length, not the limit: most bodies are small.
            self.req_body
                .reserve(declared.unwrap_or(0).min(limit).min(64 * 1024));
        }

        loop {
            let remain =
                deadline.map(|deadline| deadline.saturating_duration_since(Instant::now()));
            let step = if remain.is_some_and(|remain| remain.is_zero()) {
                BodyStep::TimedOut
            } else {
                // Cancel safe: data is taken off the stream only when ready.
                let read = async {
                    match self.stream.recv_data().await {
                        Ok(Some(mut buf)) => BodyStep::Chunk(buf.copy_to_bytes(buf.remaining())),
                        Ok(None) => BodyStep::End,
                        Err(e) => BodyStep::Failed(std::io::Error::other(e.to_string())),
                    }
                };
                within(remain, read).await.unwrap_or(BodyStep::TimedOut)
            };
            match step {
                BodyStep::Chunk(chunk) => {
                    if self.req_body.len() + chunk.len() > limit {
                        // Stop the peer from sending more
                        self.req_body_done = true;
                        self.stream
                            .stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
                        return Some(Err(RequestBodyTooLarge { limit }.into_io()));
                    }
                    self.req_body.extend_from_slice(&chunk);
                }
                BodyStep::End => break,
                BodyStep::Failed(e) => {
                    self.req_body_done = true;
                    return Some(Err(e));
                }
                BodyStep::TimedOut => {
                    return Some(Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "req_body_h3 timed out",
                    )));
                }
            }

            // Cooperative yield per RT
            cfg_if::cfg_if! {
                if #[cfg(all(target_os = "linux", feature = "rt-glommio"))] {
                    glommio::yield_if_needed().await;
                } else if #[cfg(feature = "rt-tokio")] {
                    tokio::task::yield_now().await;
                }
            }
        }

        self.req_body_done = true;
        Some(Ok(std::mem::take(&mut self.req_body).freeze()))
    }

    #[inline]
    fn status_code(&mut self, status: StatusCode) -> &mut Self {
        self.res_status = status;
        self
    }

    #[inline]
    fn header(&mut self, name: HeaderName, value: HeaderValue) -> std::io::Result<&mut Self> {
        self.resp_headers.append(name, value);
        Ok(self)
    }

    #[inline]
    fn header_str(&mut self, name: &str, value: &str) -> std::io::Result<&mut Self> {
        use http::HeaderValue;
        let header_name = HeaderName::from_str(name).map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("invalid header name {}: {}", name, e),
            )
        })?;
        let header_value = HeaderValue::from_str(value).map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("invalid header value {}: {}", value, e),
            )
        })?;
        self.resp_headers.append(header_name, header_value);
        Ok(self)
    }

    #[inline]
    fn headers(&mut self, headers: &HeaderMap) -> std::io::Result<&mut Self> {
        for (k, v) in headers {
            self.resp_headers.append(k, v.clone());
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

    #[inline]
    fn body(&mut self, body: Bytes) -> &mut Self {
        self.resp_body = body;
        self
    }

    #[inline]
    async fn eom_async(&mut self) -> std::io::Result<()> {
        // Build and send head
        let mut res = http::Response::builder().status(self.res_status);
        for (k, v) in self.resp_headers.iter() {
            res = res.header(k, v);
        }
        let res = res.body(()).map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("invalid H3 response: {e}"),
            )
        })?;
        self.response_started = true;
        let sent = within(self.send_timeout, self.stream.send_response(res)).await;
        self.sent(sent)?;

        // Send body
        let body = std::mem::take(&mut self.resp_body);
        if !body.is_empty() {
            let sent = within(self.send_timeout, self.stream.send_data(body)).await;
            self.sent(sent)?;
        }

        // Finish H3 stream
        let sent = within(self.send_timeout, self.stream.finish()).await;
        self.sent(sent)?;
        self.finished = true;
        Ok(())
    }
}

#[async_trait::async_trait(?Send)]
impl H3Streaming for H3Session {
    #[inline]
    async fn start_h3_streaming(&mut self) -> std::io::Result<()> {
        // Build response head from current status + accumulated headers
        let mut res = http::Response::builder().status(self.res_status);
        for (k, v) in self.resp_headers.iter() {
            res = res.header(k, v);
        }
        let res = res.body(()).map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("invalid H3 response: {e}"),
            )
        })?;

        // Send only headers (no body, no FIN)
        self.response_started = true;
        let sent = within(self.send_timeout, self.stream.send_response(res)).await;
        self.sent(sent)
    }

    #[inline]
    async fn send_h3_data(&mut self, chunk: bytes::Bytes, end_stream: bool) -> std::io::Result<()> {
        let sent = within(self.send_timeout, self.stream.send_data(chunk)).await;
        self.sent(sent)?;

        if end_stream {
            let sent = within(self.send_timeout, self.stream.finish()).await;
            self.sent(sent)?;
            self.finished = true;
        }
        Ok(())
    }
}
