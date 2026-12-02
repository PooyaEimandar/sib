use crate::network::http::server::H2Config;

cfg_if::cfg_if! {
    // Glommio runtime (Linux)
    if #[cfg(all(target_os = "linux", feature = "rt-glommio", not(feature = "rt-tokio")))] {

        use core::pin::Pin;
        use core::task::{Context, Poll};

        struct IoStream<S>(pub S);

        // Adapt glommio's AsyncRead/AsyncWrite to the tokio::io traits
        // that h2 expects.
        impl<S: futures_lite::io::AsyncRead + Unpin> tokio::io::AsyncRead for IoStream<S> {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut tokio::io::ReadBuf<'_>,
            ) -> Poll<std::io::Result<()>> {
                let unfilled = buf.initialize_unfilled();
                match Pin::new(&mut self.0).poll_read(cx, unfilled) {
                    Poll::Ready(Ok(n)) => {
                        unsafe { buf.assume_init(n) };
                        buf.advance(n);
                        Poll::Ready(Ok(()))
                    }
                    Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                    Poll::Pending => Poll::Pending,
                }
            }
        }

        impl<S: futures_lite::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for IoStream<S> {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                data: &[u8],
            ) -> Poll<std::io::Result<usize>> {
                Pin::new(&mut self.0).poll_write(cx, data)
            }

            fn poll_flush(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Pin::new(&mut self.0).poll_flush(cx)
            }

            fn poll_shutdown(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Pin::new(&mut self.0).poll_close(cx)
            }
        }

        /// Serve one HTTP/2 connection. The handshake must finish within
        /// `io_timeout`, a transport that stalls is closed as on Tokio (see
        /// `IdleIo`), and a connection without live streams for `io_timeout` is
        /// shut down. Stream tasks end with the connection, or when `shutdown`
        /// is cancelled.
        pub(crate) async fn serve_h2<S, T>(
            stream: S,
            service: T,
            config: &H2Config,
            peer_addr: std::net::IpAddr,
            shutdown: tokio_util::sync::CancellationToken,
        ) -> std::io::Result<()>
        where
            S: futures_lite::io::AsyncRead + futures_lite::io::AsyncWrite + Unpin + 'static,
            T: crate::network::http::session::HAsyncService<crate::network::http::h2_session::H2Session>
                + Send
                + 'static,
        {
            use crate::network::http::{h2_session::H2Session, session::scope::ConnScope};
            use futures_lite::future::or;

            enum Next<A> {
                Stream(A),
                Idle,
                Shutdown,
            }

            let limit = io_limit(config);
            let builder = make_h2_server_builder(config);
            // Dropped on return: every stream task of this connection then ends.
            let scope = ConnScope::new();
            let stream = IdleIo::new(IoStream(stream), config.io_timeout)
                .idle_only_without(scope.probe());
            let handshake = or(
                async { Some(within(limit, builder.handshake::<_, bytes::Bytes>(stream)).await) },
                async {
                    shutdown.cancelled().await;
                    None
                },
            )
            .await;
            let mut conn = match handshake {
                None => return Ok(()),
                Some(None) => return Err(timed_out("h2 handshake timed out")),
                Some(Some(r)) => {
                    r.map_err(|e| std::io::Error::other(format!("h2 handshake error: {e}")))?
                }
            };

            let svc = std::rc::Rc::new(service);
            let max_body = config.max_request_body_bytes;
            // A stream whose peer keeps the window shut must not count as live forever.
            let send_timeout = limit;
            let slots = StreamSlots::new(config.max_concurrent_streams);

            loop {
                // Shutdown first, then a new stream; otherwise expire once idle
                // for io_timeout.
                let next = or(
                    async {
                        shutdown.cancelled().await;
                        Next::Shutdown
                    },
                    or(
                        async { Next::Stream(accept_stream(&mut conn, &slots).await) },
                        async {
                            scope.idle().await;
                            sleep_for(limit).await;
                            Next::Idle
                        },
                    ),
                )
                .await;
                let next = match next {
                    Next::Stream(next) => next,
                    Next::Shutdown => return Ok(()),
                    Next::Idle => {
                        // Idle: GOAWAY, then wait (bounded) for the peer to settle.
                        conn.graceful_shutdown();
                        let _ = within(limit, async {
                            while let Some(r) = conn.accept().await {
                                if r.is_err() {
                                    break;
                                }
                            }
                        })
                        .await;
                        return Ok(());
                    }
                };
                let (request, respond) = match next {
                    Some(Ok(x)) => x,
                    Some(Err(e)) => {
                        if e.is_io() {
                            // connection-level IO error, just stop this conn
                            return Ok(());
                        }
                        break;
                    }
                    None => break,
                };

                let service = std::rc::Rc::clone(&svc);
                let slot = slots.take();

                glommio::spawn_local(scope.bind(async move {
                    let _slot = slot;
                    H2Session::new(peer_addr, request, respond)
                        .with_max_request_body_bytes(max_body)
                        .with_send_timeout(send_timeout)
                        .serve(&*service)
                        .await;
                }))
                .detach();

                glommio::yield_if_needed().await;
            }

            Ok(())
        }

        pub(crate) async fn serve_h1<S, T>(
            mut stream: S,
            _service: T,
            config: &H2Config,
            _peer_addr: std::net::IpAddr,
        ) -> std::io::Result<()>
        where
            S: futures_lite::io::AsyncRead + futures_lite::io::AsyncWrite + Unpin + 'static,
            T: for<'a> crate::network::http::session::HAsyncService<
                    crate::network::http::h1_session_async::H1SessionAsync<'a>,
                > + Send
                + 'static,
        {
            use futures_lite::{AsyncReadExt, AsyncWriteExt};

            // Full HTTP/1.1 request serving is NOT implemented on the glommio runtime.
            // This fallback previously echoed the request back — which both reflected
            // client input and bypassed the service (and therefore any auth / rate
            // limiting wrapped around it). Until a real glommio H1 session is wired to
            // `service`, refuse http/1.1 with 501 rather than serve an unauthenticated
            // echo. Clients should negotiate h2 (the default ALPN protocol) instead.
            //
            // Drain up to the end of headers (bounded in size and in time, so a
            // silent peer cannot hold the session slot) so the peer's write
            // completes, then close. We do not parse or reflect any request content.
            const MAX_HEADER_BYTES: usize = 64 * 1024;
            let drained = within(io_limit(config), async {
                let mut buf = vec![0u8; 8192];
                let mut read = 0usize;
                loop {
                    let n = stream.read(&mut buf[read..]).await?;
                    if n == 0 {
                        break;
                    }
                    read += n;
                    if buf[..read].windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                    if read >= MAX_HEADER_BYTES {
                        break;
                    }
                    if read == buf.len() {
                        buf.resize((buf.len() * 2).min(MAX_HEADER_BYTES), 0);
                    }
                }
                Ok::<(), std::io::Error>(())
            })
            .await;
            match drained {
                Some(Ok(())) => {}
                Some(Err(e)) => return Err(std::io::Error::other(format!("h1 fallback read: {e}"))),
                None => return Err(timed_out("h1 fallback read timed out")),
            }

            let response =
                b"HTTP/1.1 501 Not Implemented\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            stream.write_all(response).await?;
            stream.flush().await?;

            Ok(())
        }
    }
    else if #[cfg(all(feature = "rt-tokio", not(feature = "rt-glommio")))] {
        use tracing::error;

        pub(crate) async fn serve_h1<S, T>(
            stream: S,
            service: T,
            config: &H2Config,
            peer_addr: std::net::IpAddr,
            shutdown: tokio_util::sync::CancellationToken,
        ) -> std::io::Result<()>
        where
            S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + 'static,
            T: for<'a> crate::network::http::session::HAsyncService<
                    crate::network::http::h1_session_async::H1SessionAsync<'a>,
                > + 'static,
        {
            use crate::network::http::h1_session_async::H1SessionAsync;
            use bytes::Bytes;
            use http::{header, HeaderMap, HeaderName, HeaderValue, Method, Uri, Version};
            use tokio::io::AsyncReadExt;

            let limit = io_limit(config);
            let mut stream = IdleIo::new(stream, config.io_timeout);
            let mut buf: Vec<u8> = Vec::with_capacity(8192);

            loop {
                // Check for shutdown before each new request
                if shutdown.is_cancelled() {
                    return Ok(());
                }

                // A limit too large for an Instant means no deadline.
                let header_deadline =
                    limit.and_then(|limit| tokio::time::Instant::now().checked_add(limit));
                // read headers
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    if buf.len() >= config.max_header_list_size as usize {
                        return Err(std::io::Error::other("request headers exceed max header list size"));
                    }

                    let mut tmp = vec![0u8; 8192];
                    let n = tokio::select! {
                        _ = shutdown.cancelled() => return Ok(()),
                        r = read_by(header_deadline, stream.read(&mut tmp)) => r?
                    };
                    if n == 0 {
                        if buf.is_empty() {
                            return Ok(());
                        }
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }

                // parse request line + headers
                let mut headers = [httparse::EMPTY_HEADER; 64];
                let mut req = httparse::Request::new(&mut headers);

                let status = req
                    .parse(&buf)
                    .map_err(|e| std::io::Error::other(format!("httparse error: {e}")))?;

                let header_len = match status {
                    httparse::Status::Complete(len) => len,
                    httparse::Status::Partial => return Err(std::io::Error::other("partial HTTP request")),
                };

                if header_len > config.max_header_list_size as usize {
                    return Err(std::io::Error::other("request headers exceed max header list size"));
                }
                let method = Method::from_bytes(req.method.unwrap_or("").as_bytes())
                    .map_err(std::io::Error::other)?;

                let uri = req.path.unwrap_or("").parse::<Uri>().map_err(std::io::Error::other)?;

                let version = match req.version {
                    Some(0) => Version::HTTP_10,
                    _ => Version::HTTP_11,
                };

                let mut req_headers = HeaderMap::new();
                for h in req.headers.iter() {
                    let name = HeaderName::from_bytes(h.name.as_bytes()).map_err(std::io::Error::other)?;
                    let value = HeaderValue::from_bytes(h.value).map_err(std::io::Error::other)?;
                    req_headers.append(name, value);
                }

                // keep-alive decision
                let connection_tokens: Vec<_> = req_headers.get_all(header::CONNECTION).iter()
                    .filter_map(|v| v.to_str().ok()).flat_map(|v| v.split(','))
                    .map(|v| v.trim().to_ascii_lowercase()).collect();
                let keep_alive = config.keep_alive && !connection_tokens.iter().any(|v| v == "close")
                    && (version == Version::HTTP_11 || connection_tokens.iter().any(|v| v == "keep-alive"));
                if req_headers.contains_key(header::TRANSFER_ENCODING) {
                    return Err(std::io::Error::other("Transfer-Encoding is not supported on requests"));
                }
                let content_length = parse_content_length(&req_headers)?;

                // WS detection BEFORE session creation
                #[cfg(feature = "net-ws-server")]
                let is_ws = crate::network::http::ws::is_h1_ws_upgrade(&method, &req_headers);

                #[cfg(not(feature = "net-ws-server"))]
                let is_ws = false;

                // If WS upgrade: DO NOT read body (service will do ws_accept + ws loop).
                let body_bytes = if is_ws {
                    if content_length != 0 { return Err(std::io::Error::other("WebSocket upgrade cannot carry a request body")); }
                    Bytes::new()
                } else {
                    if content_length > config.max_request_body_bytes {
                        // The unread body cannot be skipped safely, so close after the 413.
                        use tokio::io::AsyncWriteExt;
                        stream.write_all(crate::network::http::session::H1_413_RESPONSE).await?;
                        stream.flush().await?;
                        linger_close(&mut stream).await;
                        return Ok(());
                    }

                    // However slowly it trickles in, the whole body must arrive
                    // in time; each read alone is only bounded by io_timeout.
                    let body_deadline = limit.and_then(|limit| {
                        tokio::time::Instant::now()
                            .checked_add(limit)?
                            .checked_add(body_transfer_allowance(content_length))
                    });
                    // Grow with the bytes that arrive, not the declared length.
                    let mut body: Vec<u8> = Vec::with_capacity(content_length.min(64 * 1024));
                    let buffered_body_len = (buf.len() - header_len).min(content_length);
                    body.extend_from_slice(&buf[header_len..header_len + buffered_body_len]);

                    while body.len() < content_length {
                        let need = content_length - body.len();
                        let mut tmp = vec![0u8; need.min(64 * 1024)];
                        let n = tokio::select! {
                            _ = shutdown.cancelled() => return Ok(()),
                            r = read_by(body_deadline, stream.read(&mut tmp)) => r?
                        };
                        if n == 0 {
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::UnexpectedEof,
                                "connection closed before full request body",
                            ));
                        }
                        body.extend_from_slice(&tmp[..n]);
                    }

                    let consumed = header_len + buffered_body_len;
                    buf.drain(..consumed);

                    Bytes::from(body)
                };

                // An upgraded WebSocket may wait between messages without limit;
                // a stalled frame is still bounded (with_ws_frame_timeout).
                if is_ws {
                    stream.exempt_idle_reads();
                }

                // create session with is_ws
                let session = H1SessionAsync::new(
                    peer_addr,
                    &mut stream,
                    (method,version),
                    uri,
                    (req_headers, body_bytes),
                    keep_alive,
                    is_ws
                );
                #[cfg(feature = "net-ws-server")]
                let session = session.with_ws_frame_timeout(limit);
                let mut session = session;

                #[cfg(feature = "net-ws-server")]
                if is_ws && buf.len() > header_len {
                    session.ws_seed(&buf[header_len..]);
                }

                // delegate to service (service does ws_accept + ws loop if is_ws)
                use crate::network::http::session::Session;

                let r = service.call(&mut session).await;

                if is_ws {
                    // Service owns the socket now; it will run WS loop and end.
                    // If service uses ConnectionAborted("ws done") to signal end, treat it as normal.
                    return match r {
                        Ok(()) => Ok(()),
                        Err(e) if e.kind() == std::io::ErrorKind::ConnectionAborted => Ok(()),
                        Err(e) => Err(e),
                    };
                }

                // Normal HTTP error handling
                if let Err(e) = r {
                    // A partial fixed-length response cannot be followed by another
                    // response on this connection (for example after file truncation).
                    if e.kind() == std::io::ErrorKind::ConnectionAborted {
                        return Err(e);
                    }
                    error!("h1 service error: {e}");
                    if session.response_started() && !session.response_sent() {
                        // Part of the response is already on the wire.
                        return Err(e);
                    }
                    if !session.response_sent() {
                        // Headers the handler staged, such as Content-Length, must not frame the 500.
                        // A failed write leaves a partial response, so it closes the connection.
                        session.reset_response();
                        session
                            .status_code(http::StatusCode::INTERNAL_SERVER_ERROR)
                            .body(Bytes::new())
                            .eom_async()
                            .await?;
                    }
                } else if !session.response_sent() {
                    if session.response_started() {
                        return Err(std::io::Error::other(
                            "h1 handler returned before finishing its streamed response",
                        ));
                    }
                    session
                        .status_code(http::StatusCode::OK)
                        .body(Bytes::new())
                        .eom_async()
                        .await?;
                }

                if !session.keep_alive() {
                    // A close-delimited body needs the close (and TLS close_notify) to end.
                    use tokio::io::AsyncWriteExt;
                    let _ = stream.shutdown().await;
                    return Ok(());
                }
            }
        }

        /// Close after a response while request bytes may still be arriving.
        /// Closing with unread input makes the kernel send a reset, which can
        /// discard the response before the client reads it. So shut down the
        /// write side, then read and drop input until the client closes, for at
        /// most a second and 256 KiB.
        async fn linger_close<S>(stream: &mut S)
        where
            S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
        {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};

            if stream.shutdown().await.is_err() {
                return;
            }
            let drain = async {
                let mut buf = vec![0u8; 16 * 1024];
                let mut drained = 0usize;
                while drained < 256 * 1024 {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => drained += n,
                    }
                }
            };
            let _ = tokio::time::timeout(std::time::Duration::from_secs(1), drain).await;
        }

        /// Read with `fut`, failing with `TimedOut` once `deadline` passes.
        async fn read_by<F>(deadline: Option<tokio::time::Instant>, fut: F) -> std::io::Result<usize>
        where
            F: std::future::Future<Output = std::io::Result<usize>>,
        {
            match deadline {
                Some(deadline) => tokio::time::timeout_at(deadline, fut)
                    .await
                    .unwrap_or_else(|_| Err(timed_out("HTTP/1 request timed out"))),
                None => fut.await,
            }
        }

        pub(crate) async fn serve_h2<S, T>(
            stream: S,
            service: T,
            config: &H2Config,
            peer_addr: std::net::IpAddr,
            shutdown: tokio_util::sync::CancellationToken,
        ) -> std::io::Result<()>
        where
            S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + 'static,
            T: crate::network::http::session::HAsyncService<crate::network::http::h2_session::H2Session>
                + 'static,
        {
            use crate::network::http::{h2_session::H2Session, session::scope::ConnScope};

            let limit = io_limit(config);
            // make h2 server builder
            let builder = make_h2_server_builder(config);

            // Dropped on return: every stream task of this connection then ends.
            let scope = ConnScope::new();
            // A connection with live streams is not idle, however long its
            // handlers take; one without any expires after io_timeout.
            let stream = IdleIo::new(stream, config.io_timeout).idle_only_without(scope.probe());
            // Handshake H2 connection
            let mut conn = tokio::select! {
                _ = shutdown.cancelled() => return Ok(()),
                r = within(limit, builder.handshake(stream)) => {
                    r.ok_or_else(|| timed_out("h2 handshake timed out"))?
                }
            }
            .map_err(|e| std::io::Error::other(format!("h2 handshake error: {e}")))?;

            let svc = std::rc::Rc::new(service);
            let max_body = config.max_request_body_bytes;
            // A stream whose peer keeps the window shut must not count as live forever.
            let send_timeout = limit;
            let slots = StreamSlots::new(config.max_concurrent_streams);

            // Serve multiplexed requests
            loop {
                if shutdown.is_cancelled() {
                    return Ok(());
                }
                let next = tokio::select! {
                    _ = shutdown.cancelled() => return Ok(()),
                    r = accept_stream(&mut conn, &slots) => r
                };

                match next {
                    Some(Ok((request, respond))) => {
                        let service = std::rc::Rc::clone(&svc);
                        let slot = slots.take();

                        // Each H2 stream runs on the same LocalSet thread
                        tokio::task::spawn_local(scope.bind(async move {
                            let _slot = slot;
                            H2Session::new(peer_addr, request, respond)
                                .with_max_request_body_bytes(max_body)
                                .with_send_timeout(send_timeout)
                                .serve(&*service)
                                .await;
                        }));
                    }
                    Some(Err(e)) => {
                        error!("accept stream error from {peer_addr}: {e}");
                        break;
                    }
                    None => break, // connection closed
                }
            }
            Ok(())
        }
    }
}

fn make_h2_server_builder(config: &H2Config) -> h2::server::Builder {
    let mut builder = h2::server::Builder::new();
    // RFC 8441 extended CONNECT. The built-in WebSocket API does not serve it
    // over HTTP/2 (see H2Config::enable_connect_protocol).
    if config.enable_connect_protocol {
        builder.enable_connect_protocol();
    }
    builder
        .initial_connection_window_size(config.initial_connection_window_size)
        .initial_window_size(config.initial_window_size)
        .max_concurrent_streams(config.max_concurrent_streams)
        .max_frame_size(config.max_frame_size)
        .max_header_list_size(config.max_header_list_size);
    builder
}

// Only the Tokio server parses HTTP/1.1 bodies; glommio answers 501.
#[cfg(all(feature = "rt-tokio", not(feature = "rt-glommio")))]
fn parse_content_length(headers: &http::HeaderMap) -> std::io::Result<usize> {
    let mut parsed = None;
    for value in headers.get_all(http::header::CONTENT_LENGTH).iter() {
        let value = value.to_str().map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid Content-Length")
        })?;
        let value = value.trim();
        if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid Content-Length",
            ));
        }
        let len = value.parse::<usize>().map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid Content-Length")
        })?;
        if let Some(prev) = parsed
            && prev != len
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "conflicting Content-Length headers",
            ));
        }
        parsed = Some(len);
    }
    Ok(parsed.unwrap_or(0))
}

// The items below serve both runtimes. Each is compiled only when exactly one
// runtime is selected, like the serve functions above.
macro_rules! with_runtime {
    ($($item:item)*) => {
        $(
            #[cfg(any(
                all(target_os = "linux", feature = "rt-glommio", not(feature = "rt-tokio")),
                all(feature = "rt-tokio", not(feature = "rt-glommio"))
            ))]
            $item
        )*
    };
}

with_runtime! {
    /// `after`, capped so a timer can always add it to the current time: an
    /// `io_timeout` such as `Duration::MAX` would overflow an `Instant`. The
    /// cap, about 30 years, is as good as no limit.
    fn timer_len(after: std::time::Duration) -> std::time::Duration {
        const FAR: std::time::Duration = std::time::Duration::from_secs(30 * 365 * 24 * 3600);
        after.min(FAR)
    }
}

cfg_if::cfg_if! {
    if #[cfg(all(target_os = "linux", feature = "rt-glommio", not(feature = "rt-tokio")))] {
        type Deadline = glommio::timer::Timer;

        fn new_deadline(after: std::time::Duration) -> Deadline {
            glommio::timer::Timer::new(timer_len(after))
        }

        fn reset_deadline(deadline: &mut Deadline, after: std::time::Duration) {
            deadline.reset(timer_len(after));
        }

        fn deadline_passed(deadline: &mut Deadline, cx: &mut std::task::Context<'_>) -> bool {
            use std::future::Future;
            std::pin::Pin::new(deadline).poll(cx).is_ready()
        }

        async fn sleep(duration: std::time::Duration) {
            glommio::timer::Timer::new(timer_len(duration)).await;
        }
    } else if #[cfg(all(feature = "rt-tokio", not(feature = "rt-glommio")))] {
        type Deadline = std::pin::Pin<Box<tokio::time::Sleep>>;

        fn new_deadline(after: std::time::Duration) -> Deadline {
            Box::pin(tokio::time::sleep(after))
        }

        fn reset_deadline(deadline: &mut Deadline, after: std::time::Duration) {
            deadline.as_mut().reset(tokio::time::Instant::now() + timer_len(after));
        }

        fn deadline_passed(deadline: &mut Deadline, cx: &mut std::task::Context<'_>) -> bool {
            use std::future::Future;
            deadline.as_mut().poll(cx).is_ready()
        }

        async fn sleep(duration: std::time::Duration) {
            tokio::time::sleep(duration).await;
        }
    }
}

with_runtime! {
    /// `io_timeout` as a limit: zero means no limit, as for `H3Config`.
    pub(crate) fn io_limit(config: &H2Config) -> Option<std::time::Duration> {
        (!config.io_timeout.is_zero()).then_some(config.io_timeout)
    }

    /// Wait for `limit`, or forever without one.
    async fn sleep_for(limit: Option<std::time::Duration>) {
        match limit {
            Some(limit) => sleep(limit).await,
            None => std::future::pending().await,
        }
    }

    /// `fut`, or `None` once `limit` has passed (never without a limit).
    pub(crate) async fn within<F: std::future::Future>(
        limit: Option<std::time::Duration>,
        fut: F,
    ) -> Option<F::Output> {
        futures_lite::future::or(async { Some(fut.await) }, async {
            sleep_for(limit).await;
            None
        })
        .await
    }

    fn timed_out(what: &'static str) -> std::io::Error {
        std::io::Error::new(std::io::ErrorKind::TimedOut, what)
    }

    /// Exponential pause after failed accepts, as for the HTTP/1 server: 5 ms,
    /// doubling up to 1 s. Without one, running out of file descriptors turns
    /// the accept loop into a busy loop that logs nonstop.
    #[derive(Default)]
    pub(crate) struct AcceptBackoff {
        delay: std::time::Duration,
    }

    impl AcceptBackoff {
        const MIN: std::time::Duration = std::time::Duration::from_millis(5);
        const MAX: std::time::Duration = std::time::Duration::from_secs(1);

        pub(crate) fn succeeded(&mut self) {
            self.delay = std::time::Duration::ZERO;
        }

        /// The pause after another failure.
        fn next_delay(&mut self) -> std::time::Duration {
            self.delay = (self.delay * 2).clamp(Self::MIN, Self::MAX);
            self.delay
        }

        /// Log `error` and pause before the next accept.
        pub(crate) async fn failed(&mut self, error: &std::io::Error) {
            let delay = self.next_delay();
            tracing::error!("H2 accept error: {error}; retrying in {delay:?}");
            sleep(delay).await;
        }
    }

    /// Counts a connection's live stream tasks, so the accept loop takes no new
    /// stream while `max_concurrent_streams` of them run. h2 frees a stream's
    /// concurrency slot as soon as the peer resets it, so its limit alone does
    /// not bound the tasks a HEADERS + RST_STREAM loop leaves behind.
    struct StreamSlots {
        max: usize,
        state: std::rc::Rc<std::cell::RefCell<SlotState>>,
    }

    #[derive(Default)]
    struct SlotState {
        live: usize,
        // the accept loop, waiting for a slot
        waiter: Option<std::task::Waker>,
    }

    /// One live stream task; frees its slot when dropped.
    struct StreamSlot(std::rc::Rc<std::cell::RefCell<SlotState>>);

    impl StreamSlots {
        fn new(max_concurrent_streams: u32) -> Self {
            Self {
                max: usize::try_from(max_concurrent_streams).unwrap_or(usize::MAX).max(1),
                state: Default::default(),
            }
        }

        fn full(&self) -> bool {
            self.state.borrow().live >= self.max
        }

        fn take(&self) -> StreamSlot {
            self.state.borrow_mut().live += 1;
            StreamSlot(self.state.clone())
        }

        /// Resolves once a slot is free.
        async fn free(&self) {
            futures_lite::future::poll_fn(|cx| {
                let mut state = self.state.borrow_mut();
                if state.live < self.max {
                    return std::task::Poll::Ready(());
                }
                state.waiter = Some(cx.waker().clone());
                std::task::Poll::Pending
            })
            .await
        }
    }

    impl Drop for StreamSlot {
        fn drop(&mut self) {
            let waiter = {
                let mut state = self.0.borrow_mut();
                state.live = state.live.saturating_sub(1);
                state.waiter.take()
            };
            if let Some(waiter) = waiter {
                waiter.wake();
            }
        }
    }

    /// The next stream of `conn`, once `slots` has room for it. While full, the
    /// connection is still driven (it carries the live streams' frames), but no
    /// new stream is taken; h2 then refuses streams past its own limit, and
    /// counts streams reset before they are accepted.
    async fn accept_stream<T>(
        conn: &mut h2::server::Connection<T, bytes::Bytes>,
        slots: &StreamSlots,
    ) -> Option<
        Result<(http::Request<h2::RecvStream>, h2::server::SendResponse<bytes::Bytes>), h2::Error>,
    >
    where
        T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        while slots.full() {
            let closed = futures_lite::future::or(
                async {
                    slots.free().await;
                    None
                },
                async { Some(futures_lite::future::poll_fn(|cx| conn.poll_closed(cx)).await) },
            )
            .await;
            match closed {
                None => {}
                Some(Ok(())) => return None,
                Some(Err(e)) => return Some(Err(e)),
            }
        }
        conn.accept().await
    }
}

/// Slowest request body upload the HTTP/1.1 fallback waits for, in bytes per
/// second, on top of `io_timeout`.
#[cfg(all(feature = "rt-tokio", not(feature = "rt-glommio")))]
const MIN_BODY_BYTES_PER_SEC: u64 = 8 * 1024;

/// Time allowed to receive a `len`-byte body at `MIN_BODY_BYTES_PER_SEC`.
#[cfg(all(feature = "rt-tokio", not(feature = "rt-glommio")))]
fn body_transfer_allowance(len: usize) -> std::time::Duration {
    let len = u64::try_from(len).unwrap_or(u64::MAX);
    std::time::Duration::from_millis(len.saturating_mul(1000) / MIN_BODY_BYTES_PER_SEC)
}

with_runtime! {
    // Time out a stalled transport, not a long transfer that keeps making progress.
    // A write that cannot progress for `idle` always fails. A read that waits that
    // long fails only while the connection is idle: never for an upgraded
    // WebSocket, and not while an HTTP/2 connection has live streams. A zero
    // `idle` never times out.
    struct IdleIo<S> {
        inner: S,
        idle: std::time::Duration,
        deadline: Deadline,
        // reads may wait without limit
        reads_exempt: bool,
        // reads may wait without limit while this connection has live streams
        streams: Option<crate::network::http::session::scope::ScopeProbe>,
        // a write is waiting; its stall clock must not be reset by reads
        write_pending: bool,
    }

    impl<S> IdleIo<S> {
        fn new(inner: S, idle: std::time::Duration) -> Self {
            Self {
                inner,
                idle,
                deadline: new_deadline(idle),
                reads_exempt: false,
                streams: None,
                write_pending: false,
            }
        }
        /// Reads time out only while `streams` has no live stream.
        fn idle_only_without(
            mut self,
            streams: crate::network::http::session::scope::ScopeProbe,
        ) -> Self {
            self.streams = Some(streams);
            self
        }
        /// Reads never time out from now on (an upgraded WebSocket).
        #[cfg_attr(not(feature = "rt-tokio"), allow(dead_code))]
        fn exempt_idle_reads(&mut self) {
            self.reads_exempt = true;
        }
        fn progress(&mut self) {
            reset_deadline(&mut self.deadline, self.idle);
        }
        fn stalled<T>(
            &mut self,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<T>> {
            if !self.idle.is_zero() && deadline_passed(&mut self.deadline, cx) {
                std::task::Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "HTTP transport idle timeout",
                )))
            } else {
                std::task::Poll::Pending
            }
        }
        /// A write is pending: start its stall clock if it was not already running.
        fn write_stalled<T>(
            &mut self,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<T>> {
            if !self.write_pending {
                self.write_pending = true;
                self.progress();
            }
            self.stalled(cx)
        }
        fn wrote(&mut self) {
            self.write_pending = false;
        }
    }

    impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for IdleIo<S> {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            let before = buf.filled().len();
            match std::pin::Pin::new(&mut self.inner).poll_read(cx, buf) {
                std::task::Poll::Ready(result) => {
                    // Incoming bytes must not hide a write that cannot move.
                    if buf.filled().len() > before && !self.write_pending {
                        self.progress();
                    }
                    std::task::Poll::Ready(result)
                }
                std::task::Poll::Pending => {
                    let busy = self.reads_exempt
                        || self
                            .streams
                            .as_ref()
                            .is_some_and(|streams| streams.busy(cx));
                    if !busy {
                        return self.stalled(cx);
                    }
                    // Waiting is fine; keep the idle clock fresh for when it ends,
                    // unless it is timing a stalled write.
                    if !self.write_pending {
                        self.progress();
                    }
                    std::task::Poll::Pending
                }
            }
        }
    }

    impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for IdleIo<S> {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            match std::pin::Pin::new(&mut self.inner).poll_write(cx, buf) {
                std::task::Poll::Ready(result) => {
                    self.wrote();
                    if matches!(result, Ok(n) if n > 0) {
                        self.progress();
                    }
                    std::task::Poll::Ready(result)
                }
                std::task::Poll::Pending => self.write_stalled(cx),
            }
        }
        fn poll_flush(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            match std::pin::Pin::new(&mut self.inner).poll_flush(cx) {
                std::task::Poll::Ready(r) => {
                    self.wrote();
                    std::task::Poll::Ready(r)
                }
                std::task::Poll::Pending => self.write_stalled(cx),
            }
        }
        fn poll_shutdown(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            match std::pin::Pin::new(&mut self.inner).poll_shutdown(cx) {
                std::task::Poll::Ready(r) => {
                    self.wrote();
                    std::task::Poll::Ready(r)
                }
                std::task::Poll::Pending => self.write_stalled(cx),
            }
        }
    }
}

#[cfg(all(test, feature = "rt-tokio", not(feature = "rt-glommio")))]
#[path = "../../../tests/unit/network/http/h2_runtime_tests.rs"]
mod runtime_tests;
