//! WS signalling: the message types, the session context, and the handlers
//! for offers, ICE candidates, stats and `Ctrl`.

use super::config::{ServerConfig, StreamCtrl};
use super::control::{RestartSchedule, TokenBucket, adapted_bitrate, ctrl_needs_restart};
use super::encoder::{apply_bitrate, apply_ctrl};
use super::events::{DataChannelMessageCallback, SessionEvent, SessionEventCallback};
use super::media::{SampleTrack, StreamRuntime, spawn_stop_stream_runtime, start_stream_runtime};
use super::peer::{PeerHandle, negotiate, parse_remote_candidate, spawn_close_peer};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::sync::atomic::{AtomicI32, AtomicU64, AtomicUsize, Ordering};
use std::time::Instant;
use tokio::sync::{Mutex, Notify, RwLock, mpsc};
use tokio_util::sync::CancellationToken;
use tracing::warn;

/// Remote ICE candidates accepted for one peer connection.
pub(super) const MAX_REMOTE_CANDIDATES: usize = 64;

#[derive(Debug, Serialize, Deserialize, Clone)]
pub(super) struct IceCandidateWire {
    pub(super) candidate: String,
    #[serde(rename = "sdpMid")]
    pub(super) sdp_mid: Option<String>,
    #[serde(rename = "sdpMLineIndex")]
    pub(super) sdp_mline_index: Option<u16>,
    #[serde(rename = "usernameFragment")]
    pub(super) username_fragment: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", content = "data")]
pub(super) enum WsMsg {
    Offer(String),
    Answer(String),

    Ice(IceCandidateWire),

    ClientStats(ClientStats),
    ServerStats(ServerStats),

    Ctrl {
        width: i32,
        height: i32,
        fps: i32,
        bitrate_kbps: i32,
    },

    Info(String),
    Error(String),
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct ClientStats {
    pub rtt_ms: Option<f64>,
    pub jitter_ms: Option<f64>,
    /// Fraction of packets lost, from 0.0 to 1.0.
    pub loss: Option<f64>,
    pub fps: Option<f64>,
    pub available_in_bps: Option<f64>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct ServerStats {
    pub fps: f64,
    pub dropped_samples: u64,
}

/// Queues signalling messages for one WS session without ever waiting.
///
/// The session loop is the only reader, and it also runs the message handlers
/// that write here, so a send that waited on a full queue would deadlock the
/// session. A full queue means the client is not reading: the send cancels
/// the session instead, and the loop closes the WebSocket.
#[derive(Clone)]
pub(super) struct Outbox {
    tx: mpsc::Sender<WsMsg>,
    overflow: CancellationToken,
}

impl Outbox {
    pub(super) fn new(capacity: usize) -> (Self, mpsc::Receiver<WsMsg>) {
        let (tx, rx) = mpsc::channel(capacity);
        let overflow = CancellationToken::new();
        (Self { tx, overflow }, rx)
    }

    /// Queues `msg`; returns `false` if it was dropped.
    pub(super) fn send(&self, msg: WsMsg) -> bool {
        match self.tx.try_send(msg) {
            Ok(()) => true,
            Err(mpsc::error::TrySendError::Full(_)) => {
                if !self.overflow.is_cancelled() {
                    warn!("signalling queue full; closing the session");
                    self.overflow.cancel();
                }
                false
            }
            Err(mpsc::error::TrySendError::Closed(_)) => false,
        }
    }

    /// Cancelled once a message was dropped because the queue was full.
    pub(super) fn overflow(&self) -> &CancellationToken {
        &self.overflow
    }
}

#[inline]
fn utc_ms_now() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// One WS session's state, shared by its handlers.
#[derive(Clone)]
pub(super) struct WsCtx {
    pub(super) ws_id: u64,
    pub(super) cfg: Arc<ServerConfig>,

    pub(super) outbox: Outbox,

    pub(super) ctrl_state: Arc<RwLock<StreamCtrl>>,
    /// Frame rate of the shared capture: the server's, never a client's.
    pub(super) capture_fps: i32,
    /// The current peer connection.
    pub(super) peer: Arc<Mutex<Option<PeerHandle>>>,
    /// Remote ICE candidates the current peer connection has taken.
    pub(super) remote_candidates: Arc<AtomicUsize>,
    pub(super) runtime: Arc<RwLock<Option<StreamRuntime>>>,
    pub(super) track_slot: Arc<RwLock<Option<SampleTrack>>>,
    pub(super) audio_track_slot: Arc<RwLock<Option<SampleTrack>>>,
    /// Keyframe requests from the peer to the session's encoder.
    pub(super) keyframes: Arc<Notify>,
    /// Each peer task sends its `pc_id` here when it ends, so the session
    /// stops the media of a peer that failed or that the client closed.
    pub(super) peer_exits: mpsc::UnboundedSender<u64>,

    pub(super) pc_next_id: Arc<AtomicU64>,
    pub(super) on_event: Option<SessionEventCallback>,

    pub(super) dc_next_id: Arc<AtomicU64>,
    pub(super) on_dc_message: Option<DataChannelMessageCallback>,

    pub(super) last_bitrate_change_ms: Arc<AtomicU64>,
    /// The bitrate the client last chose with `Ctrl` (or the server's
    /// initial one): bandwidth adaptation never goes above it.
    pub(super) bitrate_ceiling_kbps: Arc<AtomicI32>,
    /// Allowance for `Offer` messages.
    pub(super) offers: Arc<std::sync::Mutex<TokenBucket>>,
    /// The pending encoder restart that size/fps `Ctrl` messages asked for;
    /// the session loop runs it when due.
    pub(super) restart: Arc<std::sync::Mutex<RestartSchedule>>,
}

impl WsCtx {
    pub(super) fn restart_schedule(&self) -> std::sync::MutexGuard<'_, RestartSchedule> {
        self.restart
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Whether the client may send another `Offer` now.
    fn take_offer_token(&self) -> bool {
        self.offers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .try_take(Instant::now())
    }
}

/// Replaces the session's media and peer with a new peer for `offer_sdp`;
/// see [`negotiate`].
///
/// The previous media stops in the background; nothing here waits for its
/// pipelines to drain. The previous peer is closed before the new one binds,
/// though, as it holds a port of the ICE range (for at most
/// `PEER_CLOSE_TIMEOUT`): a re-offer or ICE restart must not fail for want
/// of the port it is giving up.
pub(super) async fn renegotiate(
    ctx: &WsCtx,
    offer_sdp: String,
) -> std::io::Result<(SampleTrack, SampleTrack)> {
    stop_session_media(ctx).await;
    if let Some(old) = take_session_peer(ctx, None, "replaced by new Offer").await {
        old.close().await;
    }
    ctx.remote_candidates.store(0, Ordering::Relaxed);
    negotiate(ctx, offer_sdp).await
}

/// Stops the session's media after its peer connection ended on its own:
/// it failed to connect or reconnect, or the client closed it. A peer the
/// session has since replaced or closed is ignored.
pub(super) async fn handle_peer_exit(ctx: &WsCtx, pc_id: u64) {
    let peer = {
        let mut slot = ctx.peer.lock().await;
        if slot.as_ref().is_none_or(|p| p.pc_id != pc_id) {
            return;
        }
        slot.take()
    };
    stop_session_media(ctx).await;
    if let Some(cb) = ctx.on_event.as_ref() {
        cb(SessionEvent::PcClosed {
            ws_id: ctx.ws_id,
            pc_id,
            reason: Some("peer connection ended".into()),
        });
    }
    // The task has ended; this only joins it.
    if let Some(peer) = peer {
        spawn_close_peer(peer);
    }
    ctx.outbox.send(WsMsg::Info(
        "Peer connection ended; streaming stopped. Send a new Offer to restart.".into(),
    ));
}

/// Stops the session's media in the background and forgets its tracks and
/// any pending restart. No lock is held across an await.
async fn stop_session_media(ctx: &WsCtx) {
    let old = ctx.runtime.write().await.take();
    if let Some(rt) = old {
        spawn_stop_stream_runtime(rt);
    }
    *ctx.track_slot.write().await = None;
    *ctx.audio_track_slot.write().await = None;
    ctx.restart_schedule().cancel();
}

/// Takes the session's peer out (if it is still `pc_id`, when given) and
/// closes it in the background, reporting `reason`.
pub(super) async fn drop_session_peer(ctx: &WsCtx, pc_id: Option<u64>, reason: &str) {
    if let Some(peer) = take_session_peer(ctx, pc_id, reason).await {
        spawn_close_peer(peer);
    }
}

/// Takes the session's peer out (if it is still `pc_id`, when given),
/// reporting `reason`, for the caller to close.
async fn take_session_peer(ctx: &WsCtx, pc_id: Option<u64>, reason: &str) -> Option<PeerHandle> {
    let peer = {
        let mut slot = ctx.peer.lock().await;
        if pc_id.is_some_and(|id| slot.as_ref().is_none_or(|p| p.pc_id != id)) {
            return None;
        }
        slot.take()
    }?;
    if let Some(cb) = ctx.on_event.as_ref() {
        cb(SessionEvent::PcClosed {
            ws_id: ctx.ws_id,
            pc_id: peer.pc_id,
            reason: Some(reason.into()),
        });
    }
    Some(peer)
}

/// Restarts the session's encoder with its current settings, as size/fps
/// `Ctrl` messages asked (debounced by [`RestartSchedule`]). Does nothing if
/// the running encoder already has those settings. Starts one if a previous
/// restart failed and left the negotiated peer without media.
pub(super) async fn restart_stream(ctx: &WsCtx) {
    let next = ctx.ctrl_state.read().await.clone();
    let current = ctx.runtime.read().await.as_ref().map(|rt| rt.ctrl.clone());
    if current.is_some_and(|current| !ctrl_needs_restart(&current, &next)) {
        return;
    }
    let video_track = ctx.track_slot.read().await.clone();
    let audio_track = ctx.audio_track_slot.read().await.clone();
    let (Some(video_track), Some(audio_track)) = (video_track, audio_track) else {
        return;
    };
    let old = ctx.runtime.write().await.take();
    if let Some(old) = old {
        spawn_stop_stream_runtime(old);
    }
    match start_stream_runtime(ctx, next.clone(), video_track, audio_track).await {
        Ok(rt) => {
            *ctx.runtime.write().await = Some(rt);
            ctx.outbox.send(WsMsg::Info(format!(
                "CTRL applied with restart: {}x{}@{} bitrate={}kbps",
                next.width, next.height, next.fps, next.bitrate_kbps
            )));
        }
        Err(e) => {
            warn!("encoder restart failed: {e}");
            ctx.outbox.send(WsMsg::Error(format!(
                "Restart failed: {e}. Send a Ctrl or a new Offer to retry."
            )));
        }
    }
}

/// Handle websocket JSON message
pub(super) async fn handle_ws_json(ctx: WsCtx, text: &str) -> std::io::Result<()> {
    let m: WsMsg =
        serde_json::from_str(text).map_err(|e| std::io::Error::other(format!("Bad JSON: {e}")))?;

    match m {
        WsMsg::Offer(offer_sdp) => {
            if !ctx.take_offer_token() {
                ctx.outbox.send(WsMsg::Error(
                    "too many offers; wait before sending another".into(),
                ));
                return Ok(());
            }

            let (video_track, audio_track) = renegotiate(&ctx, offer_sdp).await?;
            let pc_id = ctx.peer.lock().await.as_ref().map(|p| p.pc_id);

            // Start per-user runtime
            let ctrl_now = ctx.ctrl_state.read().await.clone();
            let started =
                start_stream_runtime(&ctx, ctrl_now, video_track.clone(), audio_track.clone())
                    .await;
            let rt = match started {
                Ok(rt) => rt,
                Err(e) => {
                    // The answer is out, but there is no media for it: close
                    // the peer rather than leave the client waiting.
                    warn!("stream start failed: {e}");
                    drop_session_peer(&ctx, pc_id, "stream start failed").await;
                    return Err(std::io::Error::other(format!(
                        "streaming could not start: {e}"
                    )));
                }
            };

            *ctx.track_slot.write().await = Some(video_track);
            *ctx.audio_track_slot.write().await = Some(audio_track);
            *ctx.runtime.write().await = Some(rt);

            ctx.outbox.send(WsMsg::Info("Streaming started".into()));
        }

        WsMsg::Ice(cand) => {
            if ctx.remote_candidates.fetch_add(1, Ordering::Relaxed) >= MAX_REMOTE_CANDIDATES {
                ctx.outbox.send(WsMsg::Error(format!(
                    "too many ICE candidates (limit {MAX_REMOTE_CANDIDATES}); ignored"
                )));
            } else if let Some(peer) = ctx.peer.lock().await.as_ref() {
                match parse_remote_candidate(&cand.candidate) {
                    Ok(Some(candidate)) => {
                        if !peer.add_remote_candidate(candidate) {
                            ctx.outbox
                                .send(WsMsg::Error("ICE received but the peer is closed".into()));
                        }
                    }
                    Ok(None) => {}
                    Err(e) => {
                        ctx.outbox
                            .send(WsMsg::Error(format!("add_ice_candidate failed: {e}")));
                    }
                }
            } else {
                ctx.outbox
                    .send(WsMsg::Error("ICE received but peer is not ready".into()));
            }
        }

        WsMsg::ClientStats(st) => {
            // Keyframe on loss; the keyframe task limits the rate.
            if st.loss.unwrap_or(0.0) > 0.02 {
                ctx.keyframes.notify_one();
            }

            // Bitrate adaptation on bandwidth (rate-limited)
            let now_ms = utc_ms_now();
            let last = ctx.last_bitrate_change_ms.load(Ordering::Relaxed);
            if now_ms.saturating_sub(last) >= 1200 {
                let ceiling = ctx.bitrate_ceiling_kbps.load(Ordering::Relaxed);
                let changed = {
                    let mut stc = ctx.ctrl_state.write().await;
                    let next = adapted_bitrate(stc.bitrate_kbps, ceiling, st.available_in_bps);
                    if let Some(kbps) = next {
                        stc.bitrate_kbps = kbps;
                    }
                    next
                };
                if let Some(kbps) = changed {
                    ctx.last_bitrate_change_ms.store(now_ms, Ordering::Relaxed);
                    if let Some(rt) = ctx.runtime.read().await.as_ref() {
                        apply_bitrate(&rt.stream, kbps);
                    }
                }
            }
        }

        WsMsg::Ctrl {
            width,
            height,
            fps,
            bitrate_kbps,
        } => {
            let prev = ctx.ctrl_state.read().await.clone();
            let next = StreamCtrl {
                width,
                height,
                fps,
                bitrate_kbps,
            }
            .for_capture(ctx.capture_fps);
            *ctx.ctrl_state.write().await = next.clone();
            ctx.bitrate_ceiling_kbps
                .store(next.bitrate_kbps, Ordering::Relaxed);

            // Compared with what the encoder runs, which differs from `prev`
            // while a restart is pending.
            let running = ctx.runtime.read().await.as_ref().map(|rt| rt.ctrl.clone());
            let has_track = ctx.track_slot.read().await.is_some();
            let need_restart = match running.as_ref() {
                Some(running) => ctrl_needs_restart(running, &next),
                // A negotiated peer without media (a restart failed): start it.
                None if has_track => true,
                None => ctrl_needs_restart(&prev, &next),
            };

            if let Some(cb) = ctx.on_event.as_ref() {
                cb(SessionEvent::StreamCtrlApplied {
                    ws_id: ctx.ws_id,
                    pc_id: ctx.peer.lock().await.as_ref().map(|p| p.pc_id),
                    prev: prev.clone(),
                    next: next.clone(),
                    restarted: need_restart,
                });
            }

            if need_restart {
                if !has_track {
                    ctx.outbox.send(WsMsg::Error(
                        "Cannot restart: track not initialized. Send Offer first.".into(),
                    ));
                    return Ok(());
                }
                // Debounced and spaced out: the session loop runs it.
                ctx.restart_schedule().request(Instant::now());
                ctx.outbox.send(WsMsg::Info(
                    "CTRL requires restart (size/fps changed)".into(),
                ));
            } else if let Some(rt) = ctx.runtime.read().await.as_ref() {
                // Back to the running size and rate: no restart is needed.
                ctx.restart_schedule().cancel();
                if let Err(e) = apply_ctrl(&rt.stream, &next) {
                    ctx.outbox
                        .send(WsMsg::Error(format!("apply_ctrl failed: {e}")));
                } else {
                    // Through the keyframe task, which limits the rate.
                    ctx.keyframes.notify_one();
                    ctx.outbox.send(WsMsg::Info(format!(
                        "CTRL applied: {}x{}@{} bitrate={}kbps",
                        next.width, next.height, next.fps, next.bitrate_kbps
                    )));
                }
            } else {
                ctx.outbox.send(WsMsg::Error(
                    "CTRL received but stream is not running".into(),
                ));
            }
        }

        _ => {}
    }

    Ok(())
}
