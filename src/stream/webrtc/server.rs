//! The public `Server`: the index page, WS admission, and the session loop.

use super::config::{RtmpBroadcaster, ServerConfig, StreamCtrl};
use super::control::{OFFER_BURST, OFFERS_PER_SEC, RestartSchedule, TokenBucket};
use super::events::{DataChannelMessageCallback, SessionEvent, SessionEventCallback};
use super::media::{SampleTrack, StreamRuntime, stop_stream_runtime};
use super::peer::PeerHandle;
use super::rtmp::{Background, RtmpLifetime, run_rtmp_thread};
use super::signalling::{Outbox, WsCtx, WsMsg, handle_peer_exit, handle_ws_json, restart_stream};
use super::stun::parse_stun_url;
use crate::network::http::h1_session_async::H1SessionAsync;
use crate::network::http::h2_session::H2Session;
use crate::network::http::server::HFactory;
use crate::network::http::session::{HAsyncService, Session, WsSessionAsync};
use crate::network::http::ws::{MessageAssembler, OpCode};
use bytes::Bytes;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicI32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, Notify, RwLock, mpsc};
use tracing::{info, warn};

/// Signalling messages a session may queue for its client. A client that lets
/// the queue fill is not reading, and its session is closed.
pub(super) const OUTBOX_CAPACITY: usize = 256;

/// Time allowed to write one signalling frame to the client.
const WS_WRITE_TIMEOUT: Duration = Duration::from_secs(10);

/// WebSocket close code for a policy violation (RFC 6455, section 7.4.1).
const WS_CLOSE_POLICY: u16 = 1008;

/// WebSocket close code for a peer that went away (RFC 6455, section 7.4.1).
const WS_CLOSE_GOING_AWAY: u16 = 1001;

static ACTIVE_WS: OnceLock<AtomicU64> = OnceLock::new();

fn active_ws() -> &'static AtomicU64 {
    ACTIVE_WS.get_or_init(|| AtomicU64::new(0))
}

/// Takes one of `max` slots on `counter` (`0` means unlimited). The check and
/// the increment are one atomic step, so concurrent upgrades cannot overshoot.
pub(super) fn try_reserve(counter: &AtomicU64, max: u64) -> bool {
    counter
        .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
            (max == 0 || n < max).then_some(n + 1)
        })
        .is_ok()
}

/// One reserved WS session slot, freed when dropped: on every exit from a
/// session, and also when the session's task is dropped unfinished, as when
/// its runtime shuts down.
pub(super) struct SessionSlot {
    counter: &'static AtomicU64,
}

impl SessionSlot {
    fn try_acquire(max: u64) -> Option<Self> {
        Self::reserve(active_ws(), max)
    }

    pub(super) fn reserve(counter: &'static AtomicU64, max: u64) -> Option<Self> {
        try_reserve(counter, max).then_some(Self { counter })
    }
}

impl Drop for SessionSlot {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

/// The WebRTC screen-streaming service: serves the index page and the WS
/// signaling that starts each viewer's stream.
///
/// Starting it on a non-loopback address without an `auth_token` fails
/// unless `allow_unauthenticated` is set; see [`ServerConfig::check_bind_addr`].
///
/// With an [`RtmpBroadcaster`], the server also broadcasts the screen (and
/// the configured audio) for as long as it serves, with or without viewers.
/// The broadcast starts when the server starts serving: every `HFactory`
/// `start_*`/`serve_*` function calls `on_start` first, which starts it once
/// the address passes the configuration check. It stops when the server shuts down and drops its last
/// clone; outside an async runtime that drop waits briefly for the
/// broadcast to end its stream.
///
/// Limitation: the screen capture and the audio capture (and with them the
/// capture frame rate and the audio source) are shared through process-wide
/// state. Several `Server`s in one process share one capture of each,
/// started with the settings of whichever server started it first; each
/// server's `max_sessions` counts the sessions of all of them. Only one RTMP
/// broadcast runs at a time: a second server's waits for the first's to end.
pub struct Server {
    pub(super) cfg: ServerConfig,
    initial_ctrl: StreamCtrl,
    index: Option<Bytes>,

    dc_next_id: Arc<AtomicU64>,
    on_dc_message: Option<DataChannelMessageCallback>,

    ws_next_id: Arc<AtomicU64>,
    pc_next_id: Arc<AtomicU64>,
    on_event: Option<SessionEventCallback>,

    rtmp: Option<Arc<RtmpBroadcaster>>,
    /// The RTMP broadcast, shared with every clone serving a connection.
    pub(super) broadcast: RtmpLifetime,
}

impl Default for Server {
    fn default() -> Self {
        Server::new(ServerConfig::default(), StreamCtrl::default(), None, None)
    }
}

impl Server {
    pub fn new(
        cfg: ServerConfig,
        initial_ctrl: StreamCtrl,
        index: Option<Bytes>,
        rtmp: Option<RtmpBroadcaster>,
    ) -> Self {
        for url in &cfg.stun_urls {
            if parse_stun_url(url).is_none() {
                warn!("ignoring ICE server {url:?}: only stun:host[:port] is supported");
            }
        }
        if cfg.udp_port_count() == 0 {
            warn!(
                "empty ICE port range {}..={}: no peer connection can start",
                cfg.udp_min, cfg.udp_max
            );
        }
        if !cfg.has_auth_token() {
            if cfg.allow_unauthenticated {
                warn!(
                    "WebRTC signaling is UNAUTHENTICATED (allow_unauthenticated): any client \
                     that can reach this port can start live screen capture. Set \
                     ServerConfig.auth_token before exposing it."
                );
            } else {
                info!(
                    "WebRTC signaling has no auth_token: only loopback clients (and pages \
                     served from loopback) are accepted"
                );
            }
        }
        Self {
            cfg,
            initial_ctrl: initial_ctrl.sanitized(),
            index,
            dc_next_id: Arc::new(AtomicU64::new(1)),
            on_dc_message: None,
            ws_next_id: Arc::new(AtomicU64::new(1)),
            pc_next_id: Arc::new(AtomicU64::new(1)),
            on_event: None,
            rtmp: rtmp.map(Arc::new),
            broadcast: RtmpLifetime::default(),
        }
    }

    /// Starts the RTMP broadcast, if one is configured and not running yet.
    fn start_broadcast(&self) {
        let Some(r) = self.rtmp.clone() else {
            return;
        };
        let fps = self.initial_ctrl.fps;
        let audio = self.cfg.audio.clone();
        self.broadcast.start_once(move || {
            Background::spawn("sib-rtmp", move |stop| run_rtmp_thread(r, fps, audio, stop))
        });
    }

    /// Checks the configuration for serving on `addr`; see
    /// [`ServerConfig::check_bind_addr`]. The `HFactory` start and serve
    /// functions already call it; it is public for checking a config early.
    /// Unlike `HFactory::on_start`, it starts no RTMP broadcast.
    pub fn check_bind_addr(&self, addr: SocketAddr) -> std::io::Result<()> {
        self.cfg.check_bind_addr(addr)
    }

    pub fn set_on_dc_message(&mut self, cb: DataChannelMessageCallback) {
        self.on_dc_message = Some(cb);
    }

    pub fn set_on_event(&mut self, cb: SessionEventCallback) {
        self.on_event = Some(cb);
    }
}

impl Server {
    /// Answers a request that is not a WebSocket upgrade: the index page, or 404.
    async fn serve_index<S: Session>(&self, session: &mut S) -> std::io::Result<()> {
        if let Some(index) = self.index.clone() {
            return session
                .status_code(http::StatusCode::OK)
                .header(
                    http::header::CONTENT_LENGTH,
                    http::HeaderValue::from_str(&index.len().to_string())
                        .map_err(|e| std::io::Error::other(format!("Invalid header value: {e}")))?,
                )?
                .body(index)
                .eom_async()
                .await;
        }
        session
            .status_code(http::StatusCode::NOT_FOUND)
            .body(bytes::Bytes::from_static(b"WebRTC index page not found"))
            .eom_async()
            .await
    }
}

/// HTTP/2 carries no WebSocket here, so its requests only get the index page.
#[async_trait::async_trait(?Send)]
impl HAsyncService<H2Session> for Server {
    async fn call(&self, session: &mut H2Session) -> std::io::Result<()> {
        self.serve_index(session).await
    }
}

/// HTTP/3 carries no WebSocket either: index page only, as before the
/// session traits were split.
#[cfg(all(feature = "net-h3-server", target_os = "linux"))]
#[async_trait::async_trait(?Send)]
impl HAsyncService<crate::network::http::h3_session::H3Session> for Server {
    async fn call(
        &self,
        session: &mut crate::network::http::h3_session::H3Session,
    ) -> std::io::Result<()> {
        self.serve_index(session).await
    }
}

/// HTTP/1.1 requests get the index page, or upgrade to the signalling WebSocket.
#[async_trait::async_trait(?Send)]
impl<'a> HAsyncService<H1SessionAsync<'a>> for Server {
    async fn call(&self, session: &mut H1SessionAsync<'a>) -> std::io::Result<()> {
        if !session.is_ws() {
            return self.serve_index(session).await;
        }

        // Authorize the signaling upgrade before accepting: this channel can start
        // live screen/audio capture, so an unauthorized upgrade must never reach it.
        if let Err((status, reason)) = self.authorize_ws(session) {
            let peer = *session.peer_addr();
            warn!("rejected WS signaling upgrade from {peer}: {reason}");
            session
                .status_code(status)
                .header_str("Connection", "close")?
                .body(Bytes::from_static(b"forbidden"))
                .eom_async()
                .await?;
            return Ok(());
        }

        // Reserve a session slot before accepting. The check and the
        // increment are one atomic step, and the slot is freed on every exit.
        let max_sessions = self.cfg.effective_max_sessions();
        let Some(slot) = SessionSlot::try_acquire(max_sessions) else {
            let peer = *session.peer_addr();
            warn!(
                "rejected WS signaling upgrade from {peer}: session limit reached ({max_sessions})"
            );
            session
                .status_code(http::StatusCode::SERVICE_UNAVAILABLE)
                .header_str("Connection", "close")?
                .body(Bytes::from_static(b"session limit reached"))
                .eom_async()
                .await?;
            return Ok(());
        };

        let mut messages =
            MessageAssembler::new(self.cfg.max_message_size, self.cfg.max_message_fragments)?;

        // Accept WS
        if let Err(e) = session.ws_accept_async().await {
            session
                .status_code(http::StatusCode::BAD_REQUEST)
                .header_str("Connection", "close")?
                .eom_async()
                .await?;
            return Err(e);
        }

        // WS session state
        let ws_id = self.ws_next_id.fetch_add(1, Ordering::Relaxed);

        let on_event = self.on_event.clone();
        if let Some(cb) = on_event.as_ref() {
            cb(SessionEvent::WsAccepted { ws_id });
        }

        let (outbox, mut out_rx) = Outbox::new(OUTBOX_CAPACITY);
        let overflow = outbox.overflow().clone();
        let (peer_exits, mut peer_exits_rx) = mpsc::unbounded_channel();

        let peer: Arc<Mutex<Option<PeerHandle>>> = Arc::new(Mutex::new(None));
        let runtime: Arc<RwLock<Option<StreamRuntime>>> = Arc::new(RwLock::new(None));
        let track_slot: Arc<RwLock<Option<SampleTrack>>> = Arc::new(RwLock::new(None));
        let audio_track_slot: Arc<RwLock<Option<SampleTrack>>> = Arc::new(RwLock::new(None));
        let ctrl_state: Arc<RwLock<StreamCtrl>> = Arc::new(RwLock::new(self.initial_ctrl.clone()));

        let cfg = Arc::new(self.cfg.clone());

        let ctx = WsCtx {
            ws_id,
            cfg,

            outbox: outbox.clone(),

            ctrl_state: ctrl_state.clone(),
            capture_fps: self.initial_ctrl.fps,
            peer: peer.clone(),
            remote_candidates: Arc::new(AtomicUsize::new(0)),
            runtime: runtime.clone(),
            track_slot: track_slot.clone(),
            audio_track_slot: audio_track_slot.clone(),
            keyframes: Arc::new(Notify::new()),
            peer_exits,

            pc_next_id: self.pc_next_id.clone(),
            on_event: on_event.clone(),

            dc_next_id: self.dc_next_id.clone(),
            on_dc_message: self.on_dc_message.clone(),

            last_bitrate_change_ms: Arc::new(AtomicU64::new(0)),
            bitrate_ceiling_kbps: Arc::new(AtomicI32::new(self.initial_ctrl.bitrate_kbps)),
            offers: Arc::new(std::sync::Mutex::new(TokenBucket::new(
                OFFER_BURST,
                OFFERS_PER_SEC,
                Instant::now(),
            ))),
            restart: Arc::new(std::sync::Mutex::new(RestartSchedule::default())),
        };

        outbox.send(WsMsg::Info("WS connected".into()));

        // Keepalive: a client that sends nothing (not even a pong) within the
        // idle timeout is gone, as a half-open browser connection is, and
        // its session (and capture) ends.
        let idle_timeout = self.cfg.ws_idle_timeout;
        // A zero interval, or one too large to add to the clock, sends no pings.
        let every = self.cfg.ws_ping_interval;
        let mut pings = (!every.is_zero())
            .then(|| tokio::time::Instant::now().checked_add(every))
            .flatten()
            .map(|start| {
                let mut pings = tokio::time::interval_at(start, every);
                pings.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                pings
            });
        let mut last_inbound = Instant::now();

        // Wrap the loop so the cleanup below runs on EVERY exit path, including the
        // `?` early-returns on abnormal disconnect / write errors. Without this,
        // the session slot is never released and the shared capture hub is never torn
        // down — the host's screen keeps being captured after the client vanishes.
        let loop_result: std::io::Result<()> = async {
        loop {
            let restart_due = ctx.restart_schedule().due;
            let restart_at = restart_due.unwrap_or_else(|| Instant::now() + Duration::from_secs(3600));

            // Biased: a queue overflow ends the session at once, and queued
            // output is written before the next inbound message is read, so a
            // client sending faster than it reads is slowed to its own pace.
            tokio::select! {
                biased;

                _ = overflow.cancelled() => {
                    let payload = crate::network::http::ws::close_payload(WS_CLOSE_POLICY, "signalling queue full");
                    let _ = ws_send(session, OpCode::Close, payload).await;
                    break;
                }

                opt = out_rx.recv() => {
                    let Some(m) = opt else { break };

                    let bytes = match serde_json::to_vec(&m) {
                        Ok(v) => v,
                        Err(e) => {
                            format!(r#"{{"type":"Error","data":"json encode failed: {e}"}}"#).into_bytes()
                        }
                    };

                    ws_send(session, OpCode::Text, Bytes::from(bytes)).await?;
                }

                Some(pc_id) = peer_exits_rx.recv() => {
                    run_inline(&mut last_inbound, handle_peer_exit(&ctx, pc_id)).await;
                }

                _ = async {
                    match pings.as_mut() {
                        Some(pings) => {
                            pings.tick().await;
                        }
                        None => std::future::pending::<()>().await,
                    }
                } => {
                    if !idle_timeout.is_zero() && last_inbound.elapsed() >= idle_timeout {
                        info!("[ws#{ws_id}] no traffic for {idle_timeout:?}; closing the session");
                        let payload = crate::network::http::ws::close_payload(WS_CLOSE_GOING_AWAY, "idle timeout");
                        let _ = ws_send(session, OpCode::Close, payload).await;
                        break;
                    }
                    ws_send(session, OpCode::Ping, Bytes::new()).await?;
                }

                _ = tokio::time::sleep_until(restart_at.into()), if restart_due.is_some() => {
                    let due = ctx.restart_schedule().take_due(Instant::now());
                    if due {
                        run_inline(&mut last_inbound, restart_stream(&ctx)).await;
                    }
                }

                incoming = messages.read_async(session) => {
                    let (code, payload) = match incoming {
                        Ok(message) => message,
                        Err(error) => {
                            if error.kind() == std::io::ErrorKind::InvalidData {
                                if let Some(cb) = on_event.as_ref() {
                                    cb(SessionEvent::WsProtocolError { ws_id, message: error.to_string() });
                                }
                                // ws_close_async always uses 1000; a protocol error closes with 1002.
                                let payload = crate::network::http::ws::close_payload(1002, "protocol error");
                                let _ = ws_send(session, OpCode::Close, payload).await;
                            }
                            return Err(error);
                        }
                    };
                    last_inbound = Instant::now();
                    match code {
                        OpCode::Ping => ws_send(session, OpCode::Pong, payload).await?,
                        OpCode::Pong => {}
                        OpCode::Close => {
                            ws_send(session, OpCode::Close, payload).await?;
                            break;
                        }
                        OpCode::Text => {
                            let text = std::str::from_utf8(&payload).map_err(std::io::Error::other)?;
                            let handled = run_inline(&mut last_inbound, handle_ws_json(ctx.clone(), text)).await;
                            if let Err(e) = handled {
                                outbox.send(WsMsg::Error(format!("{e}")));
                            }
                        }
                        OpCode::Binary | OpCode::Continue => {}
                    }
                }
            }
        }
        Ok(())
        }
        .await;

        // WS loop ended — the cleanup below runs on every exit path
        if let Some(cb) = on_event.as_ref() {
            cb(SessionEvent::WsClosed {
                ws_id,
                reason: Some("ws loop ended".into()),
            });
        }

        // Cleanup: stop runtime first. No lock is held across an await.
        let rt = runtime.write().await.take();
        if let Some(rt) = rt {
            stop_stream_runtime(rt).await;
        }

        // Cleanup: close peer + emit PcClosed
        let last_peer = peer.lock().await.take();
        if let Some(peer) = last_peer {
            if let Some(cb) = on_event.as_ref() {
                cb(SessionEvent::PcClosed {
                    ws_id,
                    pc_id: peer.pc_id,
                    reason: Some("call() cleanup".into()),
                });
            }
            peer.close().await;
        }

        // Free the session slot.
        drop(slot);

        // Surface any error the loop exited with, now that teardown has completed.
        loop_result
    }
}

/// Runs a handler inline in the session loop, then restarts the idle clock
/// `last_inbound`. The loop reads nothing while a handler runs (an Offer may
/// wait a long time for capture to start, as for a screen picker), so that
/// time is not the client's silence, and a client whose pongs queued up
/// meanwhile must not be closed as idle right after.
pub(super) async fn run_inline<T>(
    last_inbound: &mut Instant,
    handler: impl Future<Output = T>,
) -> T {
    let out = handler.await;
    *last_inbound = Instant::now();
    out
}

/// Writes one WS frame, failing if the client does not take it within
/// [`WS_WRITE_TIMEOUT`], so a client that stops reading cannot hold the
/// session (and its capture) open.
async fn ws_send<S: WsSessionAsync>(
    session: &mut S,
    op: OpCode,
    payload: Bytes,
) -> std::io::Result<()> {
    tokio::time::timeout(WS_WRITE_TIMEOUT, session.ws_write_async(op, payload, true))
        .await
        .map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::TimedOut, "signalling write timed out")
        })?
}

impl HFactory for Server {
    /// Checks the configuration for `addr`, then starts the RTMP broadcast:
    /// every `start_*`/`serve_*` function calls this right before serving,
    /// which makes it the server's start.
    fn on_start(&self, addr: SocketAddr) -> std::io::Result<()> {
        self.cfg.check_bind_addr(addr)?;
        self.start_broadcast();
        Ok(())
    }

    #[cfg(any(
        feature = "net-h2-server",
        all(feature = "net-h3-server", target_os = "linux")
    ))]
    type HAsyncService = Self;

    #[cfg(any(
        feature = "net-h2-server",
        all(feature = "net-h3-server", target_os = "linux")
    ))]
    fn async_service(&self, _id: usize) -> Self::HAsyncService {
        Server {
            cfg: self.cfg.clone(),
            initial_ctrl: self.initial_ctrl.clone(),
            index: self.index.clone(),

            dc_next_id: self.dc_next_id.clone(),
            on_dc_message: self.on_dc_message.clone(),

            ws_next_id: self.ws_next_id.clone(),
            pc_next_id: self.pc_next_id.clone(),
            on_event: self.on_event.clone(),

            rtmp: self.rtmp.clone(),
            broadcast: self.broadcast.clone(),
        }
    }
}
