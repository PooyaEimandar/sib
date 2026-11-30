use crate::network::http::{
    h1_session::{BUF_LEN, Settled},
    session::{H1_413_RESPONSE, HService, RequestBodyTooLarge},
};
use bytes::BytesMut;
use may::net::TcpStream;

use std::{
    io::{Read, Write},
    net::{IpAddr, Shutdown},
    time::{Duration, Instant},
};

/// Limits of one may HTTP/1.1 connection.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ConnLimits {
    pub(crate) max_request_body_bytes: usize,
    /// Time a request head may take once its first byte arrived. The per-read
    /// `io_timeout` alone lets a client that sends a byte now and then hold
    /// the connection forever (slowloris).
    pub(crate) header_timeout: Option<Duration>,
}

impl ConnLimits {
    pub(crate) fn from_config(cfg: &crate::network::http::server::H1Config) -> Self {
        Self {
            max_request_body_bytes: cfg.max_request_body_bytes,
            header_timeout: (!cfg.io_timeout.is_zero()).then_some(cfg.io_timeout),
        }
    }
}

/// Buffers and state of one may HTTP/1.1 connection.
pub(crate) struct Conn {
    req_buf: BytesMut,
    rsp_buf: BytesMut,
    limits: ConnLimits,
    /// When the partial request head in `req_buf` must be complete.
    head_deadline: Option<Instant>,
}

impl Conn {
    pub(crate) fn new(limits: ConnLimits) -> Self {
        Self {
            req_buf: BytesMut::with_capacity(BUF_LEN),
            rsp_buf: BytesMut::with_capacity(BUF_LEN),
            limits,
            head_deadline: None,
        }
    }
}

/// What the connection does after one `read_write`.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Flow {
    /// Serve on; `true` when the socket had nothing more to give.
    Continue(bool),
    /// Every response is written and the last one ends the connection.
    Close,
}

pub(crate) fn serve<T: HService>(
    stream: &mut TcpStream,
    peer_addr: &IpAddr,
    service: T,
    limits: ConnLimits,
) -> std::io::Result<()> {
    let mut conn = Conn::new(limits);
    // wait_io() never times out; with a read timeout the next read waits instead.
    let timed = stream.read_timeout().ok().flatten().is_some();

    loop {
        match read_write(stream, peer_addr, &mut conn, &service)? {
            Flow::Close => {
                linger_close(stream, &mut conn.req_buf);
                return Ok(());
            }
            Flow::Continue(blocked) => {
                if blocked && !timed {
                    #[cfg(unix)]
                    {
                        use may::io::WaitIo;
                        stream.wait_io();
                    }
                    #[cfg(windows)]
                    {
                        may::coroutine::yield_now();
                    }
                }
            }
        }
    }
}

pub(crate) fn serve_tls<T: HService>(
    stream: &mut boring::ssl::SslStream<DeadlineStream>,
    peer_addr: &IpAddr,
    service: T,
    limits: ConnLimits,
) -> std::io::Result<()> {
    let mut conn = Conn::new(limits);
    // wait_io() never times out; with a read timeout the next read waits instead.
    let timed = stream
        .get_ref()
        .tcp()
        .read_timeout()
        .ok()
        .flatten()
        .is_some();

    loop {
        match read_write(stream, peer_addr, &mut conn, &service)? {
            Flow::Close => {
                // close_notify, then the same lingering close as plain TCP.
                let _ = stream.shutdown();
                linger_close(stream.get_mut().tcp_mut(), &mut conn.req_buf);
                return Ok(());
            }
            Flow::Continue(blocked) => {
                if blocked && !timed {
                    #[cfg(unix)]
                    {
                        use may::io::WaitIo;
                        stream.get_mut().tcp_mut().wait_io();
                    }
                    #[cfg(windows)]
                    {
                        may::coroutine::yield_now();
                    }
                }
            }
        }
    }
}

/// A TCP stream whose reads and writes fail once a deadline has passed; used
/// to bound a TLS handshake as a whole, not each read of it.
pub(crate) struct DeadlineStream {
    stream: TcpStream,
    deadline: Option<Instant>,
    io_timeout: Option<Duration>,
}

impl DeadlineStream {
    /// `deadline` bounds every read and write until `clear_deadline`; each
    /// then waits at most `io_timeout`, as the stream's own timeouts do.
    pub(crate) fn new(
        stream: TcpStream,
        deadline: Option<Instant>,
        io_timeout: Option<Duration>,
    ) -> Self {
        Self {
            stream,
            deadline,
            io_timeout,
        }
    }

    /// Drop the deadline and restore the per-read and per-write `io_timeout`.
    pub(crate) fn clear_deadline(&mut self) {
        if self.deadline.take().is_some() {
            let _ = self.stream.set_read_timeout(self.io_timeout);
            let _ = self.stream.set_write_timeout(self.io_timeout);
        }
    }

    pub(crate) fn tcp(&self) -> &TcpStream {
        &self.stream
    }

    pub(crate) fn tcp_mut(&mut self) -> &mut TcpStream {
        &mut self.stream
    }

    /// Fail once the deadline passed; otherwise wait no longer than it.
    fn arm(&self, write: bool) -> std::io::Result<()> {
        let Some(deadline) = self.deadline else {
            return Ok(());
        };
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "TLS handshake timed out",
            ));
        }
        let wait = Some(self.io_timeout.map_or(left, |t| t.min(left)));
        if write {
            self.stream.set_write_timeout(wait)
        } else {
            self.stream.set_read_timeout(wait)
        }
    }
}

impl Read for DeadlineStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.arm(false)?;
        self.stream.read(buf)
    }

    fn read_vectored(&mut self, bufs: &mut [std::io::IoSliceMut<'_>]) -> std::io::Result<usize> {
        self.arm(false)?;
        self.stream.read_vectored(bufs)
    }
}

impl Write for DeadlineStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.arm(true)?;
        self.stream.write(buf)
    }

    fn write_vectored(&mut self, bufs: &[std::io::IoSlice<'_>]) -> std::io::Result<usize> {
        self.arm(true)?;
        self.stream.write_vectored(bufs)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.stream.flush()
    }
}

/// Close after the last response without losing it. Closing a socket with
/// unread input makes the kernel send a reset, which can discard a response
/// the client has not read yet, so half-close and drain the input briefly.
fn linger_close(stream: &mut TcpStream, buf: &mut BytesMut) {
    const LINGER: Duration = Duration::from_secs(1);
    const MAX_DRAIN: usize = 256 * 1024;

    if stream.shutdown(Shutdown::Write).is_err() {
        return;
    }
    let _ = stream.set_read_timeout(Some(LINGER));
    let deadline = Instant::now() + LINGER;
    let mut drained = 0;
    while drained < MAX_DRAIN && Instant::now() < deadline {
        buf.clear();
        match read(stream, buf) {
            Ok(_) if !buf.is_empty() => drained += buf.len(),
            _ => break,
        }
    }
}

/// Read what the stream has into `buf`; `Ok(true)` when it had no more.
#[inline]
pub(crate) fn read(stream: &mut impl Read, buf: &mut bytes::BytesMut) -> std::io::Result<bool> {
    const MIN_RESERVE: usize = 1024;
    const BUF_LEN: usize = 16 * 1024;

    let rem = buf.capacity() - buf.len();
    if rem < MIN_RESERVE {
        buf.reserve(BUF_LEN.saturating_sub(rem));
    }

    // Read into zeroed bytes: a `&mut [u8]` over the spare capacity would be
    // uninitialised memory, which `Read` may not be given. The window is
    // bounded so zeroing stays cheap after a large body grew the buffer.
    let filled = buf.len();
    let window = (buf.capacity() - filled).min(BUF_LEN);
    if window == 0 {
        return Ok(true);
    }
    buf.resize(filled + window, 0);

    let result = {
        #[cfg(unix)]
        {
            let mut io_slice = [std::io::IoSliceMut::new(&mut buf[filled..])];
            stream.read_vectored(&mut io_slice)
        }

        #[cfg(not(unix))]
        {
            stream.read(&mut buf[filled..])
        }
    };
    buf.truncate(filled + result.as_ref().map_or(0, |n| *n));

    match result {
        Ok(0) => Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "read closed",
        )),
        Ok(n) => Ok(n < window),
        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => Ok(false),
        Err(e) => Err(e),
    }
}

#[inline]
pub(crate) fn write(
    stream: &mut impl Write,
    rsp_buf: &mut bytes::BytesMut,
) -> std::io::Result<(usize, bool)> {
    use bytes::Buf;

    let write_buf = rsp_buf.chunk();
    let len = write_buf.len();
    if len == 0 {
        return Ok((0, false));
    }

    let mut write_cnt = 0usize;
    let mut blocked = false;

    while write_cnt < len {
        // Use vectored on unix (fast path), plain write elsewhere (or also try vectored everywhere).
        #[cfg(unix)]
        {
            use std::io::IoSlice;
            let slice = IoSlice::new(&write_buf[write_cnt..]);
            match stream.write_vectored(std::slice::from_ref(&slice)) {
                Ok(0) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "write closed",
                    ));
                }
                Ok(n) => write_cnt += n,
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    blocked = true;
                    break;
                }
                Err(e) => return Err(e),
            }
        }

        #[cfg(not(unix))]
        {
            match stream.write(&write_buf[write_cnt..]) {
                Ok(0) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "write closed",
                    ));
                }
                Ok(n) => write_cnt += n,
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    blocked = true;
                    break;
                }
                Err(e) => return Err(e),
            }
        }
    }

    rsp_buf.advance(write_cnt);
    Ok((write_cnt, blocked))
}

/// Write a whole buffer, yielding while the stream would block.
fn flush_all(stream: &mut impl Write, rsp_buf: &mut BytesMut) -> std::io::Result<()> {
    while !rsp_buf.is_empty() {
        let (written, blocked) = write(stream, rsp_buf)?;
        if blocked && written == 0 {
            may::coroutine::yield_now();
        }
    }
    Ok(())
}

fn read_write<S, T>(
    stream: &mut S,
    peer_addr: &IpAddr,
    conn: &mut Conn,
    service: &T,
) -> std::io::Result<Flow>
where
    S: Read + Write,
    T: HService,
{
    let Conn {
        req_buf,
        rsp_buf,
        limits,
        head_deadline,
    } = conn;

    // Prioritize draining any pending response bytes
    let mut blocked = false;
    if !rsp_buf.is_empty() {
        let (_, wblocked) = write(stream, rsp_buf)?;
        blocked |= wblocked;
        if !rsp_buf.is_empty() {
            return Ok(Flow::Continue(true)); // will call wait_io()
        }
    }

    // Now read a fresh request
    let rblocked = read(stream, req_buf)?;
    blocked |= rblocked;

    let mut served = false;
    let mut last = None;

    // Serve as many requests as are fully buffered
    loop {
        use crate::network::http::h1_session;
        let parsed = h1_session::new_session_with_limit(
            stream,
            peer_addr,
            req_buf,
            rsp_buf,
            limits.max_request_body_bytes,
        );
        let mut sess = match parsed {
            Ok(Some(sess)) => sess,
            Ok(None) => break,
            Err(e) if RequestBodyTooLarge::is(&e) => {
                // Answer after any responses already queued, then close: the
                // body still on the wire cannot be told apart from a request.
                rsp_buf.extend_from_slice(H1_413_RESPONSE);
                last = Some(Settled::Close);
                break;
            }
            Err(e) => return Err(e),
        };
        served = true;

        let call_result = service.call(&mut sess);
        let unread_body_remains = sess.finish_request()?;

        let failed = call_result.is_err();
        match call_result {
            Ok(()) => {}
            // only abort if the service explicitly wants hard close
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionAborted => return Err(e),
            Err(e) => tracing::error!("h1 service error from {peer_addr}: {e}"),
        }

        // A handler can leave a half-built or missing response behind, even
        // when it returns Ok. A complete response lets the next pipelined
        // request be served, even after a handler error.
        match sess.settle(failed) {
            // Unread body bytes would be parsed as the next request.
            Settled::Reuse if unread_body_remains => {
                last = Some(Settled::Close);
                break;
            }
            Settled::Reuse => {}
            settled => {
                last = Some(settled);
                break;
            }
        }
    }

    match last {
        None => {
            let (_, wblocked) = write(stream, rsp_buf)?;
            blocked |= wblocked;
        }
        // The client must get every queued response before the connection closes.
        Some(Settled::Close) => {
            flush_all(stream, rsp_buf)?;
            return Ok(Flow::Close);
        }
        Some(_) => {
            flush_all(stream, rsp_buf)?;
            return Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionAborted,
                "connection cannot be reused after this request",
            ));
        }
    }

    // A request head must arrive whole within the header timeout.
    if req_buf.is_empty() {
        *head_deadline = None;
    } else if served || head_deadline.is_none() {
        *head_deadline = limits.header_timeout.map(|t| Instant::now() + t);
    } else if head_deadline.is_some_and(|deadline| Instant::now() >= deadline) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "request head was not complete within io_timeout",
        ));
    }

    Ok(Flow::Continue(blocked))
}

#[cfg(test)]
#[path = "../../../tests/unit/network/http/h1_server_tests.rs"]
mod tests;
