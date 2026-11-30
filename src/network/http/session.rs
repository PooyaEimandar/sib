use http::{HeaderName, HeaderValue};

/// Default limit on one request body, for every protocol: 4 MiB.
pub const DEFAULT_MAX_REQUEST_BODY_BYTES: usize = 4 * 1024 * 1024;

/// A request body was larger than the server's `max_request_body_bytes`.
///
/// Over HTTP/1.1 and HTTP/2 the server answers 413 itself when the declared
/// `Content-Length` is too large, before the handler runs. An HTTP/2 body
/// without one is counted as it arrives: `req_body_async` returns this error,
/// and a handler that passes it back gets a 413 if its response has not
/// started. Over HTTP/3 `req_body_async` returns this error and the stream is
/// reset. Test for it with [`RequestBodyTooLarge::is`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestBodyTooLarge {
    pub limit: usize,
}

impl RequestBodyTooLarge {
    pub fn into_io(self) -> std::io::Error {
        std::io::Error::new(std::io::ErrorKind::InvalidData, self)
    }

    /// Whether `error` reports a request body over its limit.
    pub fn is(error: &std::io::Error) -> bool {
        error.get_ref().is_some_and(|inner| inner.is::<Self>())
    }
}

impl std::fmt::Display for RequestBodyTooLarge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "request body exceeds {} bytes", self.limit)
    }
}

impl std::error::Error for RequestBodyTooLarge {}

/// The whole HTTP/1.1 response sent when a request body is too large. The
/// unread body would be parsed as the next request, so the connection closes.
pub(crate) const H1_413_RESPONSE: &[u8] =
    b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

#[async_trait::async_trait(?Send)]
pub trait Session {
    fn peer_addr(&self) -> &std::net::IpAddr;
    fn req_host(&self) -> Option<(String, Option<u16>)>;
    fn req_method(&self) -> http::Method;
    fn req_method_str(&self) -> Option<&str>;
    fn req_path(&self) -> String;
    fn req_path_bytes(&self) -> &[u8];
    fn req_query(&self) -> String;
    fn req_http_version(&self) -> http::Version;
    fn req_headers(&self) -> http::HeaderMap;
    fn req_header(&self, header: &http::HeaderName) -> Option<http::HeaderValue>;
    fn req_body(&mut self, timeout: std::time::Duration) -> std::io::Result<&[u8]>;
    /// Next part of the request body, or `None` once it has been read completely.
    /// HTTP/2 yields one DATA frame per call; HTTP/1 and HTTP/3 yield the whole body
    /// in a single call. Loop until `None` to read a body portably.
    async fn req_body_async(
        &mut self,
        timeout: std::time::Duration,
    ) -> Option<std::io::Result<bytes::Bytes>>;

    fn write_all_eom(&mut self, status: &[u8]) -> std::io::Result<()>;

    fn status_code(&mut self, status: http::StatusCode) -> &mut Self;

    fn start_h1_streaming(&mut self) -> std::io::Result<()>;
    async fn start_h1_streaming_async(&mut self) -> std::io::Result<()>;

    #[cfg(feature = "net-h2-server")]
    fn start_h2_streaming(&mut self) -> std::io::Result<super::h2_session::H2Stream>;

    async fn start_h3_streaming(&mut self) -> std::io::Result<()>;

    fn send_h1_data(&mut self, chunk: &[u8], end_stream: bool) -> std::io::Result<()>;
    async fn send_h1_data_async(&mut self, data: &[u8], last: bool) -> std::io::Result<()>;
    async fn send_h3_data(&mut self, chunk: bytes::Bytes, end_stream: bool) -> std::io::Result<()>;

    fn header(&mut self, name: HeaderName, value: HeaderValue) -> std::io::Result<&mut Self>;
    fn header_str(&mut self, name: &str, value: &str) -> std::io::Result<&mut Self>;
    fn headers(&mut self, headers: &http::HeaderMap) -> std::io::Result<&mut Self>;
    fn headers_str(&mut self, header_val: &[(&str, &str)]) -> std::io::Result<&mut Self>;
    fn body(&mut self, body: bytes::Bytes) -> &mut Self;
    fn eom(&mut self) -> std::io::Result<()>;
    async fn eom_async(&mut self) -> std::io::Result<()>;

    #[cfg(feature = "net-ws-server")]
    fn is_ws(&self) -> bool;

    #[cfg(all(feature = "net-ws-server", feature = "net-h1-server"))]
    fn ws_accept(&mut self) -> std::io::Result<()>;

    #[cfg(all(feature = "net-ws-server", feature = "net-h2-server"))]
    async fn ws_accept_async(&mut self) -> std::io::Result<()>;

    #[cfg(all(feature = "net-ws-server", feature = "net-h1-server"))]
    fn ws_read(
        &mut self,
    ) -> std::io::Result<(crate::network::http::ws::OpCode, bytes::Bytes, bool)>;

    #[cfg(all(feature = "net-ws-server", feature = "net-h2-server"))]
    async fn ws_read_async(
        &mut self,
    ) -> std::io::Result<(crate::network::http::ws::OpCode, bytes::Bytes, bool)>;

    #[cfg(all(feature = "net-ws-server", feature = "net-h1-server"))]
    fn ws_write(
        &mut self,
        op: crate::network::http::ws::OpCode,
        payload: &bytes::Bytes,
        fin: bool,
    ) -> std::io::Result<()>;

    #[cfg(all(feature = "net-ws-server", feature = "net-h2-server"))]
    async fn ws_write_async(
        &mut self,
        op: crate::network::http::ws::OpCode,
        payload: bytes::Bytes,
        fin: bool,
    ) -> std::io::Result<()>;

    #[cfg(all(feature = "net-ws-server", feature = "net-h1-server"))]
    fn ws_close(&mut self, reason: Option<&bytes::Bytes>) -> std::io::Result<()>;

    #[cfg(all(feature = "net-ws-server", feature = "net-h2-server"))]
    async fn ws_close_async(&mut self, reason: Option<bytes::Bytes>) -> std::io::Result<()>;
}

pub trait HService {
    fn call<S: Session>(&self, session: &mut S) -> std::io::Result<()>;
}

#[async_trait::async_trait(?Send)]
pub trait HAsyncService {
    async fn call<S: Session>(&self, session: &mut S) -> std::io::Result<()>;
}

/// Ties the per-stream tasks of one HTTP/2 or HTTP/3 connection to it and
/// counts the live ones.
///
/// [`ConnScope::bind`] wraps a stream's future; when the scope is dropped,
/// every wrapped future stops at its next poll, so a detached task cannot
/// outlive its connection or the session slot the connection holds.
/// Glommio has no task set like Tokio's `JoinSet`, and the count also tells
/// an idle connection (no live streams) from a busy one.
///
/// Users name its items by path (`session::scope::ConnScope`) rather than
/// through a re-export, so a feature set that leaves one unused does not trip
/// `unused_imports`.
#[cfg(any(
    feature = "net-h2-server",
    all(feature = "net-h3-server", target_os = "linux")
))]
pub(crate) mod scope {
    use std::{
        cell::RefCell,
        collections::HashMap,
        future::Future,
        pin::Pin,
        rc::Rc,
        task::{Context, Poll, Waker},
    };

    #[derive(Default)]
    struct State {
        closed: bool,
        live: usize,
        next_id: u64,
        // tasks to wake when the scope closes, by Scoped id
        tasks: HashMap<u64, Waker>,
        // tasks to wake when the last live future ends
        idle: Vec<Waker>,
    }

    impl State {
        fn wait_idle(&mut self, waker: &Waker) {
            if !self.idle.iter().any(|w| w.will_wake(waker)) {
                self.idle.push(waker.clone());
            }
        }
    }

    pub(crate) struct ConnScope {
        state: Rc<RefCell<State>>,
    }

    impl ConnScope {
        pub(crate) fn new() -> Self {
            Self {
                state: Rc::new(RefCell::new(State::default())),
            }
        }

        /// Run `fut` until it ends (`Some`) or this scope is dropped (`None`).
        /// It counts as live until it ends or is dropped.
        pub(crate) fn bind<F: Future>(&self, fut: F) -> Scoped<F> {
            let mut state = self.state.borrow_mut();
            state.live += 1;
            state.next_id += 1;
            Scoped {
                fut: Box::pin(fut),
                state: self.state.clone(),
                id: state.next_id,
            }
        }

        /// Futures bound and not yet ended.
        pub(crate) fn live(&self) -> usize {
            self.state.borrow().live
        }

        pub(crate) fn probe(&self) -> ScopeProbe {
            ScopeProbe {
                state: self.state.clone(),
            }
        }

        /// Resolves once no bound future is live; at once if none is.
        pub(crate) fn idle(&self) -> Idle {
            Idle {
                state: self.state.clone(),
            }
        }
    }

    impl Drop for ConnScope {
        fn drop(&mut self) {
            let tasks: Vec<Waker> = {
                let mut state = self.state.borrow_mut();
                state.closed = true;
                state.tasks.drain().map(|(_, waker)| waker).collect()
            };
            for waker in tasks {
                waker.wake();
            }
        }
    }

    /// Read-only view of a [`ConnScope`] for the connection's transport.
    #[derive(Clone)]
    pub(crate) struct ScopeProbe {
        state: Rc<RefCell<State>>,
    }

    impl ScopeProbe {
        /// Whether a bound future is live. If so, `cx` is woken once none is.
        pub(crate) fn busy(&self, cx: &Context<'_>) -> bool {
            let mut state = self.state.borrow_mut();
            if state.live == 0 {
                return false;
            }
            state.wait_idle(cx.waker());
            true
        }
    }

    pub(crate) struct Idle {
        state: Rc<RefCell<State>>,
    }

    impl Future for Idle {
        type Output = ();

        fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
            let mut state = self.state.borrow_mut();
            if state.live == 0 {
                return Poll::Ready(());
            }
            state.wait_idle(cx.waker());
            Poll::Pending
        }
    }

    pub(crate) struct Scoped<F: Future> {
        fut: Pin<Box<F>>,
        state: Rc<RefCell<State>>,
        id: u64,
    }

    impl<F: Future> Future for Scoped<F> {
        type Output = Option<F::Output>;

        fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
            let this = self.get_mut();
            if this.state.borrow().closed {
                return Poll::Ready(None);
            }
            // No borrow is held while the stream's own future runs.
            if let Poll::Ready(output) = this.fut.as_mut().poll(cx) {
                return Poll::Ready(Some(output));
            }
            let mut state = this.state.borrow_mut();
            match state.tasks.get_mut(&this.id) {
                Some(waker) if waker.will_wake(cx.waker()) => {}
                Some(waker) => waker.clone_from(cx.waker()),
                None => {
                    state.tasks.insert(this.id, cx.waker().clone());
                }
            }
            Poll::Pending
        }
    }

    impl<F: Future> Drop for Scoped<F> {
        fn drop(&mut self) {
            let idle = {
                let mut state = self.state.borrow_mut();
                state.tasks.remove(&self.id);
                state.live = state.live.saturating_sub(1);
                if state.live == 0 {
                    std::mem::take(&mut state.idle)
                } else {
                    Vec::new()
                }
            };
            for waker in idle {
                waker.wake();
            }
        }
    }
}

#[cfg(all(
    test,
    any(
        feature = "net-h2-server",
        all(feature = "net-h3-server", target_os = "linux")
    )
))]
#[path = "../../../tests/unit/network/http/session_tests.rs"]
mod tests;
