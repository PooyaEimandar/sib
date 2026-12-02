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
#[cfg(any(
    feature = "net-h1-server",
    all(
        feature = "net-h2-server",
        feature = "rt-tokio",
        not(feature = "rt-glommio")
    )
))]
pub(crate) const H1_413_RESPONSE: &[u8] =
    b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

/// Largest WebSocket frame payload the HTTP/1.1 sessions accept: 1 MiB.
#[cfg(all(
    feature = "net-ws-server",
    any(feature = "net-h1-server", feature = "net-h2-server")
))]
pub(crate) const MAX_WS_FRAME_BYTES: usize = 1 << 20;

/// Check how a buffered (not streamed) HTTP/1.1 response with a body is
/// framed; both HTTP/1.1 sessions apply it. Such a body is framed by its
/// Content-Length alone: a staged `length` must match `body_len`, and
/// Transfer-Encoding is refused, since only a streamed body can be chunked.
/// Either mistake would let the client read the body's end, and so the next
/// response on the connection, at the wrong place.
#[cfg(any(feature = "net-h1-server", feature = "net-h2-server"))]
pub(crate) fn check_h1_buffered_framing(
    length: Option<u64>,
    chunked: bool,
    body_len: u64,
) -> std::io::Result<()> {
    let invalid = |msg| std::io::Error::new(std::io::ErrorKind::InvalidInput, msg);
    if chunked {
        return Err(invalid(
            "Transfer-Encoding needs a streamed response (start_h1_streaming)",
        ));
    }
    match length {
        Some(length) if length < body_len => Err(invalid("body is longer than its Content-Length")),
        Some(length) if length > body_len => {
            Err(invalid("body is shorter than its Content-Length"))
        }
        _ => Ok(()),
    }
}

/// What every session supports, whatever its protocol: the request, a
/// response staged with status, headers and body, and
/// [`eom_async`](Self::eom_async) to send it.
///
/// The rest of the API is split into capability traits, each implemented only
/// by the sessions that support it, so calling a capability a transport lacks
/// fails to compile rather than returning an error at run time:
///
/// | Trait | Methods | Implemented by |
/// |---|---|---|
/// | `BlockingSession` | `req_body`, `eom`, `write_all_eom` | `H1Session`, `H1SessionAsync` |
/// | `H1Streaming` | `start_h1_streaming`, `send_h1_data` | `H1Session`, `H1SessionAsync` |
/// | `H1StreamingAsync` | `start_h1_streaming_async`, `send_h1_data_async` | `H1SessionAsync` |
/// | `H2Streaming` | `start_h2_streaming` | `H2Session` |
/// | `H3Streaming` | `start_h3_streaming`, `send_h3_data` | `H3Session` |
/// | `WsSession` | `is_ws`, `ws_accept`, `ws_read`, `ws_write`, `ws_close` | `H1Session` |
/// | `WsSessionAsync` | `is_ws`, `ws_accept_async`, `ws_read_async`, `ws_write_async`, `ws_close_async` | `H1SessionAsync` |
///
/// A capability that depends on the request or the runtime is still checked
/// when it is used: `ws_accept` answers a request that is not a WebSocket
/// upgrade with 400 and an error, and the blocking methods of
/// `H1SessionAsync` fail on a current-thread Tokio runtime.
///
/// Services name the capabilities they need in their bounds; see [`HService`]
/// and [`HAsyncService`] for which sessions each server runs them on.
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

    /// Next part of the request body, or `None` once it has been read completely.
    /// HTTP/2 yields one DATA frame per call; HTTP/1 and HTTP/3 yield the whole body
    /// in a single call. Loop until `None` to read a body portably.
    async fn req_body_async(
        &mut self,
        timeout: std::time::Duration,
    ) -> Option<std::io::Result<bytes::Bytes>>;

    fn status_code(&mut self, status: http::StatusCode) -> &mut Self;
    fn header(&mut self, name: HeaderName, value: HeaderValue) -> std::io::Result<&mut Self>;
    fn header_str(&mut self, name: &str, value: &str) -> std::io::Result<&mut Self>;
    fn headers(&mut self, headers: &http::HeaderMap) -> std::io::Result<&mut Self>;
    fn headers_str(&mut self, header_val: &[(&str, &str)]) -> std::io::Result<&mut Self>;
    fn body(&mut self, body: bytes::Bytes) -> &mut Self;

    /// Send the staged status, headers and body, and end the response. On the
    /// `may` HTTP/1.1 server (`H1Session`) this completes at once, as `eom`.
    async fn eom_async(&mut self) -> std::io::Result<()>;
}

/// The blocking response API: read the whole request body and send the
/// response from the calling thread or coroutine.
///
/// `H1Session` (the `may` HTTP/1.1 server) implements it natively.
/// `H1SessionAsync` (the HTTP/1.1 side of the HTTP/2 server) blocks the Tokio
/// worker for it, which fails on a current-thread runtime; prefer
/// [`Session::eom_async`] there.
///
/// ```
/// use bytes::Bytes;
/// use sib::network::http::session::{BlockingSession, HService};
///
/// struct Hello;
///
/// // `start_h1` and `start_h1_tls` can serve it: `H1Session` is a `BlockingSession`.
/// impl<S: BlockingSession> HService<S> for Hello {
///     fn call(&self, session: &mut S) -> std::io::Result<()> {
///         session
///             .status_code(http::StatusCode::OK)
///             .header_str("Content-Type", "text/plain")?
///             .body(Bytes::from_static(b"hello"))
///             .eom()
///     }
/// }
/// ```
#[cfg(any(feature = "net-h1-server", feature = "net-h2-server"))]
pub trait BlockingSession: Session {
    /// The whole request body, read within `timeout`.
    fn req_body(&mut self, timeout: std::time::Duration) -> std::io::Result<&[u8]>;

    /// Set the status from its three ASCII digits (`b"404"`), then end the
    /// response as [`eom`](Self::eom) does, with the staged headers and body.
    /// Fails with `InvalidInput` if `status` is not a valid status code.
    fn write_all_eom(&mut self, status: &[u8]) -> std::io::Result<()>;

    /// Send the staged status, headers and body, and end the response.
    fn eom(&mut self) -> std::io::Result<()>;
}

/// A streamed HTTP/1.1 response body, sent with blocking writes.
#[cfg(any(feature = "net-h1-server", feature = "net-h2-server"))]
pub trait H1Streaming: BlockingSession {
    /// Send the staged status and headers now; the body follows with
    /// [`send_h1_data`](Self::send_h1_data).
    fn start_h1_streaming(&mut self) -> std::io::Result<()>;

    /// Send the next part of the body; `end_stream` ends the response.
    fn send_h1_data(&mut self, chunk: &[u8], end_stream: bool) -> std::io::Result<()>;
}

/// A streamed HTTP/1.1 response body, sent with async writes.
#[cfg(feature = "net-h2-server")]
#[async_trait::async_trait(?Send)]
pub trait H1StreamingAsync: Session {
    /// Send the staged status and headers now; the body follows with
    /// [`send_h1_data_async`](Self::send_h1_data_async).
    async fn start_h1_streaming_async(&mut self) -> std::io::Result<()>;

    /// Send the next part of the body; `last` ends the response.
    async fn send_h1_data_async(&mut self, data: &[u8], last: bool) -> std::io::Result<()>;
}

/// A streamed HTTP/2 response body.
///
/// Only `H2Session` has it, so a service generic over [`Session`] alone cannot
/// call it:
///
/// ```compile_fail,E0599
/// use sib::network::http::session::{HAsyncService, Session};
///
/// struct Stream;
///
/// #[async_trait::async_trait(?Send)]
/// impl<S: Session> HAsyncService<S> for Stream {
///     async fn call(&self, session: &mut S) -> std::io::Result<()> {
///         let _stream = session.start_h2_streaming()?;
///         Ok(())
///     }
/// }
/// ```
#[cfg(feature = "net-h2-server")]
pub trait H2Streaming: Session {
    /// Send the staged status and headers now, and return the stream the body
    /// is sent on.
    fn start_h2_streaming(&mut self) -> std::io::Result<super::h2_session::H2Stream>;
}

/// A streamed HTTP/3 response body.
#[cfg(all(feature = "net-h3-server", target_os = "linux"))]
#[async_trait::async_trait(?Send)]
pub trait H3Streaming: Session {
    /// Send the staged status and headers now; the body follows with
    /// [`send_h3_data`](Self::send_h3_data).
    async fn start_h3_streaming(&mut self) -> std::io::Result<()>;

    /// Send the next part of the body; `end_stream` ends the response.
    async fn send_h3_data(&mut self, chunk: bytes::Bytes, end_stream: bool) -> std::io::Result<()>;
}

/// WebSocket over the `may` HTTP/1.1 server, with blocking reads and writes.
#[cfg(all(feature = "net-ws-server", feature = "net-h1-server"))]
pub trait WsSession: BlockingSession {
    /// Whether the request asks for a WebSocket upgrade.
    fn is_ws(&self) -> bool;

    /// Answer a WebSocket upgrade with `101`. A request that is not one gets a
    /// `400` that closes the connection, and an error.
    fn ws_accept(&mut self) -> std::io::Result<()>;

    /// Next frame: its opcode, unmasked payload and FIN bit.
    fn ws_read(
        &mut self,
    ) -> std::io::Result<(crate::network::http::ws::OpCode, bytes::Bytes, bool)>;

    fn ws_write(
        &mut self,
        op: crate::network::http::ws::OpCode,
        payload: &bytes::Bytes,
        fin: bool,
    ) -> std::io::Result<()>;

    /// Send a Close frame with status 1000 and an optional UTF-8 reason of at
    /// most 123 bytes.
    fn ws_close(&mut self, reason: Option<&bytes::Bytes>) -> std::io::Result<()>;
}

/// WebSocket over the HTTP/1.1 side of the HTTP/2 server, with async reads
/// and writes. HTTP/2 itself has no WebSocket here, so a server that answers
/// both serves them with separate impls:
///
/// ```
/// use sib::network::http::{
///     h1_session_async::H1SessionAsync,
///     h2_session::H2Session,
///     session::{HAsyncService, Session, WsSessionAsync},
///     ws::OpCode,
/// };
///
/// struct Echo;
///
/// async fn not_found<S: Session>(session: &mut S) -> std::io::Result<()> {
///     session.status_code(http::StatusCode::NOT_FOUND).eom_async().await
/// }
///
/// #[async_trait::async_trait(?Send)]
/// impl HAsyncService<H2Session> for Echo {
///     async fn call(&self, session: &mut H2Session) -> std::io::Result<()> {
///         not_found(session).await
///     }
/// }
///
/// #[async_trait::async_trait(?Send)]
/// impl<'a> HAsyncService<H1SessionAsync<'a>> for Echo {
///     async fn call(&self, session: &mut H1SessionAsync<'a>) -> std::io::Result<()> {
///         if !session.is_ws() {
///             return not_found(session).await;
///         }
///         session.ws_accept_async().await?;
///         loop {
///             let (op, payload, fin) = session.ws_read_async().await?;
///             if op == OpCode::Close {
///                 return session.ws_close_async(None).await;
///             }
///             session.ws_write_async(op, payload, fin).await?;
///         }
///     }
/// }
/// ```
///
/// A service that needs WebSocket on every session cannot be served by
/// `start_h2_tls`, which also runs it on `H2Session`:
///
/// ```compile_fail,E0277
/// use sib::network::http::{
///     h2_session::H2Session,
///     session::{HAsyncService, WsSessionAsync},
/// };
///
/// struct WsOnly;
///
/// #[async_trait::async_trait(?Send)]
/// impl<S: WsSessionAsync> HAsyncService<S> for WsOnly {
///     async fn call(&self, session: &mut S) -> std::io::Result<()> {
///         session.ws_accept_async().await
///     }
/// }
///
/// // The bound `start_h2_tls` places on its service, in part.
/// fn served_over_h2<T: HAsyncService<H2Session>>(_: T) {}
/// served_over_h2(WsOnly);
/// ```
#[cfg(all(feature = "net-ws-server", feature = "net-h2-server"))]
#[async_trait::async_trait(?Send)]
pub trait WsSessionAsync: Session {
    /// Whether the request asks for, or was upgraded to, a WebSocket.
    fn is_ws(&self) -> bool;

    /// Answer a WebSocket upgrade with `101`. A request that is not one gets a
    /// `400` that closes the connection, and an error.
    async fn ws_accept_async(&mut self) -> std::io::Result<()>;

    /// Next frame: its opcode, unmasked payload and FIN bit.
    async fn ws_read_async(
        &mut self,
    ) -> std::io::Result<(crate::network::http::ws::OpCode, bytes::Bytes, bool)>;

    async fn ws_write_async(
        &mut self,
        op: crate::network::http::ws::OpCode,
        payload: bytes::Bytes,
        fin: bool,
    ) -> std::io::Result<()>;

    /// Send a Close frame with status 1000 and an optional UTF-8 reason of at
    /// most 123 bytes.
    async fn ws_close_async(&mut self, reason: Option<bytes::Bytes>) -> std::io::Result<()>;
}

/// A blocking request handler for sessions of type `S`.
///
/// `start_h1` and `start_h1_tls` run the factory's `Service` on `H1Session`,
/// so it must implement `HService<H1Session<'a>>` for every `'a`. The usual
/// way is one generic impl bounded by the capabilities the handler uses:
/// `impl<S: BlockingSession> HService<S> for MyService`, adding `WsSession`
/// or `H1Streaming` as needed.
pub trait HService<S: Session> {
    fn call(&self, session: &mut S) -> std::io::Result<()>;
}

/// An async request handler for sessions of type `S`.
///
/// Each server runs the factory's `HAsyncService` on fixed session types:
///
/// - `start_h2_tls`, `serve_h2_tls` and `serve_http1`: `H2Session` and
///   `H1SessionAsync`, since one port answers both HTTP/2 and HTTP/1.1;
/// - `start_h3_tls`: `H3Session`.
///
/// A handler that needs only [`Session`] is one generic impl,
/// `impl<S: Session> HAsyncService<S> for MyService`. A handler that uses a
/// capability only some of those sessions have implements each session type
/// on its own (see `WsSessionAsync` for an example).
#[async_trait::async_trait(?Send)]
pub trait HAsyncService<S: Session> {
    async fn call(&self, session: &mut S) -> std::io::Result<()>;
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
        #[cfg(test)]
        pub(crate) fn live(&self) -> usize {
            self.state.borrow().live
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

    /// Only the HTTP/2 transport asks whether streams are live, to keep its
    /// idle timer off while a handler runs.
    #[cfg(feature = "net-h2-server")]
    mod probe {
        use super::{ConnScope, State};
        use std::{cell::RefCell, rc::Rc, task::Context};

        impl ConnScope {
            pub(crate) fn probe(&self) -> ScopeProbe {
                ScopeProbe {
                    state: self.state.clone(),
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
    }
    #[cfg(feature = "net-h2-server")]
    pub(crate) use probe::ScopeProbe;

    /// Waiting for a scope to go idle: only the glommio HTTP/2 loop and the
    /// HTTP/3 loop time out an idle connection this way.
    #[cfg(any(
        test,
        all(
            target_os = "linux",
            feature = "rt-glommio",
            not(feature = "rt-tokio"),
            feature = "net-h2-server"
        ),
        all(feature = "net-h3-server", target_os = "linux")
    ))]
    mod idle {
        use super::{ConnScope, State};
        use std::{
            cell::RefCell,
            future::Future,
            pin::Pin,
            rc::Rc,
            task::{Context, Poll},
        };

        impl ConnScope {
            /// Resolves once no bound future is live; at once if none is.
            pub(crate) fn idle(&self) -> Idle {
                Idle {
                    state: self.state.clone(),
                }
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
