use crate::network::http::session::HAsyncService;
use std::{future::Future, time::Duration};
use tracing::error;

/// HTTP/3 error code H3_NO_ERROR (RFC 9114, section 8.1).
const H3_NO_ERROR: u32 = 0x100;

/// Per-connection settings taken from `H3Config`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct H3Limits {
    /// Bounds the HTTP/3 handshake and each request head, and closes a
    /// connection that has had no live request for this long. Zero disables it.
    pub(crate) io_timeout: Duration,
    pub(crate) max_request_body_bytes: usize,
    /// SETTINGS_MAX_FIELD_SECTION_SIZE: largest request header section accepted.
    pub(crate) max_field_section_size: u64,
    /// Advertise extended CONNECT (RFC 9220).
    pub(crate) enable_connect_protocol: bool,
}

impl H3Limits {
    fn limit(&self) -> Option<Duration> {
        (!self.io_timeout.is_zero()).then_some(self.io_timeout)
    }
}

/// Serve one QUIC connection. Every request runs in its own task, bound to the
/// connection: when this returns, all of them end. The QUIC keep-alive keeps an
/// idle connection open, so the connection is closed here once it has had no
/// live request for `io_timeout`.
#[cfg(any(
    all(target_os = "linux", feature = "rt-glommio", not(feature = "rt-tokio")),
    all(feature = "rt-tokio", not(feature = "rt-glommio"))
))]
pub(crate) async fn serve<T>(
    connection: quinn::Connection,
    service: T,
    peer_addr: std::net::IpAddr,
    limits: H3Limits,
) -> std::io::Result<()>
where
    T: HAsyncService<super::h3_session::H3Session> + Send + 'static,
{
    use crate::network::http::{h3_session::H3Session, session::scope::ConnScope};

    let limit = limits.limit();
    let quic = connection.clone();
    let mut builder = h3::server::builder();
    builder
        .enable_extended_connect(limits.enable_connect_protocol)
        .max_field_section_size(limits.max_field_section_size);
    let handshake = within(
        limit,
        builder.build::<h3_quinn::Connection, bytes::Bytes>(h3_quinn::Connection::new(connection)),
    )
    .await;
    let mut h3_conn = match handshake {
        Some(Ok(h)) => h,
        Some(Err(e)) => {
            error!("h3 handshake failed: {e:?}");
            return Err(std::io::Error::other(format!("h3 handshake failed: {e:?}")));
        }
        None => {
            quic.close(quinn::VarInt::from_u32(H3_NO_ERROR), b"handshake timeout");
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "h3 handshake timed out",
            ));
        }
    };

    let svc = std::rc::Rc::new(service);
    let max_body = limits.max_request_body_bytes;
    // Dropped on return: every request task of this connection then ends.
    let scope = ConnScope::new();

    loop {
        // A new request wins; otherwise expire once idle for io_timeout.
        let next = futures_lite::future::or(async { Some(h3_conn.accept().await) }, async {
            scope.idle().await;
            sleep(limit).await;
            None
        })
        .await;
        let Some(next) = next else {
            // Idle: GOAWAY, then close the QUIC connection.
            let _ = within(limit, h3_conn.shutdown(0)).await;
            quic.close(quinn::VarInt::from_u32(H3_NO_ERROR), b"idle");
            break;
        };
        match next {
            Ok(Some(resolver)) => {
                let service = std::rc::Rc::clone(&svc);
                // Resolve the head in the request's own task, so a slow one
                // cannot hold up the others.
                spawn_local(scope.bind(async move {
                    let (req, stream) = match within(limit, resolver.resolve_request()).await {
                        Some(Ok(resolved)) => resolved,
                        Some(Err(e)) => {
                            error!("resolve_request: {e:?}");
                            return;
                        }
                        None => {
                            tracing::debug!("h3 request head from {peer_addr} timed out");
                            return;
                        }
                    };
                    H3Session::new(peer_addr, req, stream)
                        .with_max_request_body_bytes(max_body)
                        .with_send_timeout(limit)
                        .serve(&*service)
                        .await;
                }));
            }
            Ok(None) => break, // graceful close
            Err(e) => {
                error!("h3 accept error: {e:?}");
                break;
            }
        }

        // Cooperative yield to keep the executor responsive
        yield_now().await;
    }

    Ok(())
}

/// `fut`, or `None` once `limit` has passed (never without a limit).
pub(crate) async fn within<F: Future>(limit: Option<Duration>, fut: F) -> Option<F::Output> {
    futures_lite::future::or(async { Some(fut.await) }, async {
        sleep(limit).await;
        None
    })
    .await
}

/// Wait for `limit`, or forever without one.
async fn sleep(limit: Option<Duration>) {
    let Some(duration) = limit else {
        return std::future::pending().await;
    };
    cfg_if::cfg_if! {
        if #[cfg(all(target_os = "linux", feature = "rt-glommio", not(feature = "rt-tokio")))] {
            glommio::timer::Timer::new(duration).await;
        } else if #[cfg(all(feature = "rt-tokio", not(feature = "rt-glommio")))] {
            tokio::time::sleep(duration).await;
        } else {
            let _ = duration;
            std::future::pending::<()>().await;
        }
    }
}

#[cfg(all(target_os = "linux", feature = "rt-glommio", not(feature = "rt-tokio")))]
fn spawn_local<F>(fut: F)
where
    F: Future + 'static,
    F::Output: 'static,
{
    glommio::spawn_local(fut).detach();
}

#[cfg(all(feature = "rt-tokio", not(feature = "rt-glommio")))]
fn spawn_local<F>(fut: F)
where
    F: Future + 'static,
    F::Output: 'static,
{
    // Detached: the task ends with the connection scope it is bound to.
    drop(tokio::task::spawn_local(fut));
}

#[cfg(all(target_os = "linux", feature = "rt-glommio", not(feature = "rt-tokio")))]
async fn yield_now() {
    glommio::yield_if_needed().await;
}

#[cfg(all(feature = "rt-tokio", not(feature = "rt-glommio")))]
async fn yield_now() {
    tokio::task::yield_now().await;
}

#[cfg(all(test, feature = "rt-tokio", not(feature = "rt-glommio")))]
#[path = "../../../tests/unit/network/http/h3_tests.rs"]
mod tests;
