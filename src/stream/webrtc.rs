//! - ONE shared screen capturer (raw NV12) -> broadcast hub
//! - Per-WS-session (per-user) encoder pipeline (appsrc -> scale/caps -> H264 encoder -> appsink)
//! - Each user can set its own bitrate/resolution/fps via Ctrl without affecting the other
//! - When last WS disconnects, capture hub is stopped.

use crate::network::http::{
    server::HFactory,
    session::{HAsyncService, Session},
    ws::{MessageAssembler, OpCode},
};
use bytes::Bytes;
use glib::prelude::ObjectExt;
use gst::prelude::*;
use gstreamer as gst;
use gstreamer_app as gst_app;
use gstreamer_video as gst_video;
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    task::Poll,
    time::{Duration, Instant},
};
use str0m::{
    Candidate, Event, Input, Output, Rtc, RtcConfig,
    change::SdpOffer,
    channel::ChannelId,
    format::Codec,
    media::{Direction, Frequency, MediaAdded, MediaKind, MediaTime, Mid, Pt},
    net::{DatagramRecv, Protocol, Receive, Transmit},
};
use tokio::{
    net::UdpSocket,
    sync::{Mutex, Notify, RwLock, broadcast, mpsc},
};
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn};

/// Signalling messages a session may queue for its client. A client that lets
/// the queue fill is not reading, and its session is closed.
const OUTBOX_CAPACITY: usize = 256;
/// Remote ICE candidates accepted for one peer connection.
const MAX_REMOTE_CANDIDATES: usize = 64;
/// Shortest gap between keyframes forced by the peer's requests.
const KEYFRAME_MIN_INTERVAL: Duration = Duration::from_millis(500);
/// Time allowed to write one signalling frame to the client.
const WS_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// WebSocket close code for a policy violation (RFC 6455, section 7.4.1).
const WS_CLOSE_POLICY: u16 = 1008;

/// Public webRTC server config
#[derive(Debug, Clone)]
pub struct ServerConfig {
    /// UDP port range for ICE. Each peer connection binds one port in this
    /// range on each of its host candidate addresses: the source address of
    /// the default IPv4 and IPv6 routes, and IPv4 loopback. Other interfaces
    /// are not used.
    pub udp_min: u16,
    pub udp_max: u16,
    /// STUN servers, as `stun:host[:port]` (port 3478 by default). Each peer
    /// connection sends a binding request to each server from its matching
    /// host sockets and trickles the server-reflexive address it learns to
    /// the client as an `Ice` message. Only plain STUN over UDP is supported:
    /// `stuns:` and TURN URLs are ignored (with a warning), so a server behind
    /// a NAT that maps ports differently per destination is unreachable.
    pub stun_urls: Vec<String>,

    /// Optional shared secret for WS signaling. When `Some`, every WS upgrade must
    /// present a matching `token` — either the `?token=...` query parameter or the
    /// `Sec-WebSocket-Protocol` header. When `None`, no token is required.
    pub auth_token: Option<String>,

    /// Allowed `Origin` header values (exact match)
    pub allowed_origins: Vec<String>,

    /// Maximum number of concurrent WS sessions. `0` means unlimited.
    pub max_sessions: u64,

    /// Maximum bytes in one complete signaling message, across all fragments.
    pub max_message_size: usize,
    /// Maximum data frames in one signaling message. Must be nonzero.
    pub max_message_fragments: usize,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            udp_min: 50000,
            udp_max: 50100,
            stun_urls: vec!["stun:stun.l.google.com:19302".into()],
            auth_token: None,
            allowed_origins: Vec::new(),
            max_sessions: 0,
            max_message_size: 1024 * 1024,
            max_message_fragments: 128,
        }
    }
}

/// Extract the WS auth token from the `?token=` query parameter or the
/// `Sec-WebSocket-Protocol` header (the two channels a browser `WebSocket` can use).
fn ws_token_from_request<S: Session>(session: &S) -> Option<String> {
    let query = session.req_query();
    for pair in query.trim_start_matches('?').split('&') {
        if let Some(v) = pair.strip_prefix("token=") {
            // Browsers send it through encodeURIComponent.
            return percent_decode(v);
        }
    }
    session
        .req_header(&http::HeaderName::from_static("sec-websocket-protocol"))
        .and_then(|v| v.to_str().ok().map(|s| s.trim().to_owned()))
}

/// Decode `%XX` escapes in a query value; `+` stays literal. Malformed escapes yield `None`.
fn percent_decode(value: &str) -> Option<String> {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = bytes.get(i + 1..i + 3)?;
            if !hex.iter().all(u8::is_ascii_hexdigit) {
                return None;
            }
            out.push(u8::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// Constant-time byte comparison, to avoid leaking the secret via timing.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[derive(Debug, Clone)]
pub struct StreamCtrl {
    pub width: i32,
    pub height: i32,
    pub fps: i32,
    pub bitrate_kbps: i32,
}

impl Default for StreamCtrl {
    fn default() -> Self {
        Self {
            width: 1280,
            height: 720,
            fps: 60,
            bitrate_kbps: 6000,
        }
    }
}

impl StreamCtrl {
    /// Narrowest and widest accepted output dimension, in pixels.
    const DIM_RANGE: (i32, i32) = (64, 4096);
    const FPS_RANGE: (i32, i32) = (1, 120);
    const KBPS_RANGE: (i32, i32) = (300, 100_000);

    /// These settings limited to what the encoders accept: even dimensions
    /// within `DIM_RANGE`, and frame rate and bitrate within their ranges.
    /// Values come from clients, and GStreamer panics on out-of-range
    /// properties.
    fn sanitized(&self) -> Self {
        let dim = |v: i32| v.clamp(Self::DIM_RANGE.0, Self::DIM_RANGE.1) & !1;
        Self {
            width: dim(self.width),
            height: dim(self.height),
            fps: self.fps.clamp(Self::FPS_RANGE.0, Self::FPS_RANGE.1),
            bitrate_kbps: self
                .bitrate_kbps
                .clamp(Self::KBPS_RANGE.0, Self::KBPS_RANGE.1),
        }
    }

    /// [`Self::sanitized`], with the frame rate also capped at the shared
    /// capture's: an encoder's `videorate` only drops frames, so asking it
    /// for more than capture delivers fails caps negotiation and freezes
    /// that viewer's video.
    fn for_capture(&self, capture_fps: i32) -> Self {
        let mut ctrl = self.sanitized();
        ctrl.fps = ctrl.fps.min(capture_fps.max(Self::FPS_RANGE.0));
        ctrl
    }
}

fn ctrl_needs_restart(prev: &StreamCtrl, next: &StreamCtrl) -> bool {
    prev.width != next.width || prev.height != next.height || prev.fps != next.fps
}

#[derive(Debug, Serialize, Deserialize, Clone)]
struct IceCandidateWire {
    candidate: String,
    #[serde(rename = "sdpMid")]
    sdp_mid: Option<String>,
    #[serde(rename = "sdpMLineIndex")]
    sdp_mline_index: Option<u16>,
    #[serde(rename = "usernameFragment")]
    username_fragment: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", content = "data")]
enum WsMsg {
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

// Shared capture hub
// one capture pipeline (raw NV12) -> broadcast frames to all encoders
#[derive(Clone)]
struct CapturedFrame {
    data: Bytes,              // raw NV12 bytes
    caps: gst::Caps,          // actual capture dimensions and frame rate
    dur: std::time::Duration, // frame duration
}

struct CaptureHub {
    /// Identifies this hub in the shared slot, so a failed hub's watcher
    /// removes only itself.
    id: u64,
    pipeline: gst::Pipeline,
    stop: CancellationToken,
    bus_handle: tokio::task::JoinHandle<()>,
    tx: broadcast::Sender<CapturedFrame>,
}

impl CaptureHub {
    /// Whether the hub's bus watcher still runs. It ends when capture fails
    /// (and retires the hub) or when the runtime it was spawned on shuts
    /// down, as when a server is stopped and started again.
    fn is_running(&self) -> bool {
        !self.bus_handle.is_finished()
    }
}

impl Drop for CaptureHub {
    fn drop(&mut self) {
        // The RTMP task sees `stop` and ends its broadcast with EOS.
        self.stop.cancel();
        self.bus_handle.abort();
        set_null_detached(&self.pipeline);
    }
}

#[derive(Clone)]
pub struct RtmpBroadcaster {
    pub ingest_url: String,
    pub stream_key: String,
    pub bitrate_kbps: Option<u32>,
    pub gop_seconds: Option<u32>,
}

/// Masks the stream key, also where the ingest URL repeats it.
impl std::fmt::Debug for RtmpBroadcaster {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RtmpBroadcaster")
            .field(
                "ingest_url",
                &redact(&self.ingest_url, Some(&self.stream_key)),
            )
            .field("stream_key", &"<redacted>")
            .field("bitrate_kbps", &self.bitrate_kbps)
            .field("gop_seconds", &self.gop_seconds)
            .finish()
    }
}

static CAPTURE_HUB: OnceLock<Arc<RwLock<Option<Arc<CaptureHub>>>>> = OnceLock::new();
static ACTIVE_WS: OnceLock<AtomicU64> = OnceLock::new();

fn capture_hub_slot() -> &'static Arc<RwLock<Option<Arc<CaptureHub>>>> {
    CAPTURE_HUB.get_or_init(|| Arc::new(RwLock::new(None)))
}
fn active_ws() -> &'static AtomicU64 {
    ACTIVE_WS.get_or_init(|| AtomicU64::new(0))
}

/// Takes one of `max` slots on `counter` (`0` means unlimited). The check and
/// the increment are one atomic step, so concurrent upgrades cannot overshoot.
fn try_reserve(counter: &AtomicU64, max: u64) -> bool {
    counter
        .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
            (max == 0 || n < max).then_some(n + 1)
        })
        .is_ok()
}

type HubSlot = RwLock<Option<Arc<CaptureHub>>>;

/// One reserved WS session slot, freed when dropped: on every exit from a
/// session, and also when the session's task is dropped unfinished, as when
/// its runtime shuts down.
struct SessionSlot {
    counter: &'static AtomicU64,
    hubs: &'static HubSlot,
}

impl SessionSlot {
    fn try_acquire(max: u64) -> Option<Self> {
        Self::reserve(active_ws(), capture_hub_slot(), max)
    }

    fn reserve(counter: &'static AtomicU64, hubs: &'static HubSlot, max: u64) -> Option<Self> {
        try_reserve(counter, max).then_some(Self { counter, hubs })
    }
}

impl Drop for SessionSlot {
    fn drop(&mut self) {
        if self.counter.fetch_sub(1, Ordering::AcqRel) == 1 {
            stop_idle_capture_hub(self.counter, self.hubs);
        }
    }
}

/// Stops the capture hub if no session holds a slot. It awaits nothing, so
/// it works without a running runtime: dropping the hub cancels its tasks and
/// sets the capture pipeline to NULL on a thread of its own.
fn stop_idle_capture_hub(counter: &AtomicU64, hubs: &HubSlot) {
    // A held lock belongs to a session starting its media, which holds a
    // slot and stops the hub when it leaves, or to a failed hub's watcher,
    // which is removing the hub itself.
    let Ok(mut slot) = hubs.try_write() else {
        return;
    };
    // Checked under the lock: a session that reserves a slot after this
    // point waits for the lock and then starts a new hub.
    if counter.load(Ordering::Acquire) != 0 {
        return;
    }
    let hub = slot.take();
    drop(slot);
    if hub.is_some() {
        info!("stopping capture hub (no active WS)");
    }
}

/// Queues signalling messages for one WS session without ever waiting.
///
/// The session loop is the only reader, and it also runs the message handlers
/// that write here, so a send that waited on a full queue would deadlock the
/// session. A full queue means the client is not reading: the send cancels
/// the session instead, and the loop closes the WebSocket.
#[derive(Clone)]
struct Outbox {
    tx: mpsc::Sender<WsMsg>,
    overflow: CancellationToken,
}

impl Outbox {
    fn new(capacity: usize) -> (Self, mpsc::Receiver<WsMsg>) {
        let (tx, rx) = mpsc::channel(capacity);
        let overflow = CancellationToken::new();
        (Self { tx, overflow }, rx)
    }

    /// Queues `msg`; returns `false` if it was dropped.
    fn send(&self, msg: WsMsg) -> bool {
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
    fn overflow(&self) -> &CancellationToken {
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

// GStreamer stream pieces
struct GstStream {
    pipeline: gst::Pipeline,
    // video-only controls
    capsfilter: Option<gst::Element>,
    encoder: Option<gst::Element>,
    frame_counter: Arc<AtomicU64>,
    dropped_counter: Arc<AtomicU64>,
}

/// One session's media: its encoder pipelines and the tasks that feed and
/// drain them. Dropping it cancels the tasks and stops the pipelines.
struct StreamRuntime {
    // video: encoder pipeline
    stream: GstStream,
    // audio (kept per-user, simplest)
    audio_stream: Option<GstStream>,
    // cancels every task below
    stop: CancellationToken,
    // capture pusher, encoder pumps, stats reporter and bus logger
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl StreamRuntime {
    fn pipelines(&self) -> Vec<gst::Pipeline> {
        std::iter::once(&self.stream)
            .chain(self.audio_stream.as_ref())
            .map(|s| s.pipeline.clone())
            .collect()
    }
}

impl Drop for StreamRuntime {
    fn drop(&mut self) {
        self.stop.cancel();
        for task in &self.tasks {
            task.abort();
        }
        // After `stop_stream_runtime` the pipelines are already NULL and this
        // does nothing; otherwise it stops them off the async runtime.
        for pipeline in self.pipelines() {
            set_null_detached(&pipeline);
        }
    }
}

// Property helpers
fn prop_type(elem: &gst::Element, prop: &str) -> Option<glib::Type> {
    elem.find_property(prop).map(|ps| ps.value_type())
}

/// Whether glib lets `set_property` change this property after construction;
/// it panics on read-only and construct-only properties.
fn prop_writable(ps: &glib::ParamSpec) -> bool {
    let flags = ps.flags();
    flags.contains(glib::ParamFlags::WRITABLE) && !flags.contains(glib::ParamFlags::CONSTRUCT_ONLY)
}

/// `value` limited to `min..=max`, or `None` for an inverted range (where
/// `Ord::clamp` would panic).
fn clamp_to<T: Ord>(value: T, min: T, max: T) -> Option<T> {
    (min <= max).then(|| value.min(max).max(min))
}

/// Sets an integer property of any width, clamped to the property's declared
/// range. glib panics on an out-of-range value; this never does. Unknown,
/// read-only and non-integer properties are left alone.
fn set_prop_int(elem: &gst::Element, prop: &str, value: u64) {
    let Some(ps) = elem.find_property(prop) else {
        return;
    };
    if !prop_writable(&ps) {
        return;
    }
    let value: Option<glib::Value> = if let Some(p) = ps.downcast_ref::<glib::ParamSpecUInt64>() {
        clamp_to(value, p.minimum(), p.maximum()).map(Into::into)
    } else if let Some(p) = ps.downcast_ref::<glib::ParamSpecInt64>() {
        let v = i64::try_from(value).unwrap_or(i64::MAX);
        clamp_to(v, p.minimum(), p.maximum()).map(Into::into)
    } else if let Some(p) = ps.downcast_ref::<glib::ParamSpecUInt>() {
        let v = u32::try_from(value).unwrap_or(u32::MAX);
        clamp_to(v, p.minimum(), p.maximum()).map(Into::into)
    } else if let Some(p) = ps.downcast_ref::<glib::ParamSpecInt>() {
        let v = i32::try_from(value).unwrap_or(i32::MAX);
        clamp_to(v, p.minimum(), p.maximum()).map(Into::into)
    } else {
        None
    };
    if let Some(value) = value {
        elem.set_property_from_value(prop, &value);
    }
}

/// Sets a property from its string form (booleans, enum nicks, strings).
/// Unlike `set_property_from_str`, a value that does not parse is skipped
/// with a warning instead of panicking.
fn set_prop_from_str(elem: &gst::Element, prop: &str, value: &str) {
    let Some(ps) = elem.find_property(prop) else {
        return;
    };
    if !prop_writable(&ps) {
        return;
    }
    match glib::Value::deserialize(value, ps.value_type()) {
        Ok(v) if v.type_().is_a(ps.value_type()) => elem.set_property_from_value(prop, &v),
        _ => warn!(
            "{}: ignoring invalid value {value:?} for {prop}",
            elem.name()
        ),
    }
}

/// Whether the pipeline is NULL with no state change in flight.
fn pipeline_is_null(p: &gst::Pipeline) -> bool {
    p.current_state() == gst::State::Null && p.pending_state() == gst::State::VoidPending
}

/// Sends EOS to a PLAYING pipeline, waits up to `timeout_ms` for it to
/// drain, then sets NULL. An error on the way is logged with `secret` masked. This blocks: async code
/// goes through [`stop_pipelines`].
fn gst_stop_pipeline_graceful(p: &gst::Pipeline, timeout_ms: u64, secret: Option<&str>) {
    use gst::MessageView;

    if pipeline_is_null(p) {
        return;
    }

    // EOS only drains a pipeline that is PLAYING, and sending it during an
    // async state change deadlocks: `send_event` holds the pipeline's state
    // lock, which finishing the change needs, while a live source holds its
    // own lock waiting for the change. So wait for a pending change first,
    // and go straight to NULL if the pipeline does not settle in PLAYING.
    let (_, current, pending) = p.state(gst::ClockTime::from_mseconds(timeout_ms));
    let playing = current == gst::State::Playing && pending == gst::State::VoidPending;

    if playing
        && p.send_event(gst::event::Eos::new())
        && let Some(bus) = p.bus()
    {
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(timeout_ms);
        while std::time::Instant::now() < deadline {
            let Some(msg) = bus.timed_pop(gst::ClockTime::from_mseconds(50)) else {
                continue;
            };
            match msg.view() {
                MessageView::Eos(..) => break,
                MessageView::Error(..) => {
                    log_bus_message("stopping pipeline", &msg, secret);
                    break;
                }
                _ => {}
            }
        }
    }

    if let Err(e) = p.set_state(gst::State::Null) {
        warn!("gst set_state(NULL) failed: {e:?}");
    }
    let _ = p.state(gst::ClockTime::from_mseconds(timeout_ms));
}

/// Stops pipelines gracefully on the blocking pool, so draining EOS (up to
/// `timeout_ms` each) does not stall the shard's async runtime.
async fn stop_pipelines(pipelines: Vec<gst::Pipeline>, timeout_ms: u64, secret: Option<String>) {
    if pipelines.iter().all(pipeline_is_null) {
        return;
    }
    let task = tokio::task::spawn_blocking(move || {
        for p in &pipelines {
            gst_stop_pipeline_graceful(p, timeout_ms, secret.as_deref());
        }
    });
    if let Err(e) = task.await {
        warn!("pipeline stop task failed: {e}");
    }
}

/// Sets a pipeline to NULL without blocking the caller, on a thread of its
/// own. Not the runtime's blocking pool: this runs from destructors, also
/// while a runtime shuts down and its pool takes no new work. A pipeline that
/// is already NULL is left alone.
fn set_null_detached(pipeline: &gst::Pipeline) {
    fn set_null(pipeline: &gst::Pipeline) {
        if let Err(e) = pipeline.set_state(gst::State::Null) {
            warn!("gst set_state(NULL) failed: {e:?}");
        }
    }
    if pipeline_is_null(pipeline) {
        return;
    }
    let detached = pipeline.clone();
    let spawned = std::thread::Builder::new()
        .name("gst-stop".into())
        .spawn(move || set_null(&detached));
    if let Err(e) = spawned {
        warn!("no thread to stop a pipeline ({e}); stopping it inline");
        set_null(pipeline);
    }
}

/// Sets a started pipeline to NULL if setup fails before something else owns
/// it. [`NullOnDrop::disarm`] hands the pipeline over.
struct NullOnDrop(Option<gst::Pipeline>);

impl NullOnDrop {
    fn new(pipeline: &gst::Pipeline) -> Self {
        Self(Some(pipeline.clone()))
    }

    fn disarm(mut self) {
        self.0 = None;
    }
}

impl Drop for NullOnDrop {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            set_null_detached(&p);
        }
    }
}

/// `text` with every occurrence of `secret` masked.
fn redact(text: &str, secret: Option<&str>) -> String {
    match secret {
        Some(secret) if !secret.is_empty() => text.replace(secret, "<redacted>"),
        _ => text.to_owned(),
    }
}

/// Parses a pipeline description. The description and glib's error text can
/// quote property values such as the RTMP stream key, so the detail is logged
/// here with `secret` masked, and the caller (whose error may reach a client)
/// gets a generic error.
fn launch_pipeline(what: &str, desc: &str, secret: Option<&str>) -> std::io::Result<gst::Pipeline> {
    let element = gst::parse::launch(desc).map_err(|e| {
        error!(
            "{what} pipeline failed to parse: {}\npipeline: {}",
            redact(&e.to_string(), secret),
            redact(desc, secret)
        );
        std::io::Error::other(format!("could not build the {what} pipeline"))
    })?;
    element
        .downcast::<gst::Pipeline>()
        .map_err(|_| std::io::Error::other(format!("the {what} description is not a pipeline")))
}

fn gst_has_element(name: &str) -> bool {
    gst::ElementFactory::find(name).is_some()
}

/// Logs one bus message, with `secret` masked. Returns `true` for an error or
/// EOS: the pipeline produces nothing more after either.
fn log_bus_message(what: &str, msg: &gst::Message, secret: Option<&str>) -> bool {
    use gst::MessageView;
    match msg.view() {
        MessageView::Error(e) => {
            error!(
                "{what}: gst error from {:?}: {} (debug: {:?})",
                e.src().map(|s| s.path_string()),
                redact(&e.error().to_string(), secret),
                e.debug().map(|d| redact(&d, secret))
            );
            true
        }
        MessageView::Warning(w) => {
            warn!(
                "{what}: gst warning from {:?}: {} (debug: {:?})",
                w.src().map(|s| s.path_string()),
                redact(&w.error().to_string(), secret),
                w.debug().map(|d| redact(&d, secret))
            );
            false
        }
        MessageView::StateChanged(s) => {
            if let Some(src) = msg.src()
                && src.type_().name() == "GstPipeline"
            {
                info!(
                    "{what}: gst state changed: {:?} -> {:?}",
                    s.old(),
                    s.current()
                );
            }
            false
        }
        MessageView::Eos(..) => {
            warn!("{what}: gst EOS");
            true
        }
        _ => false,
    }
}

/// Polls a pipeline's bus until `stop` fires or, when `stop_on_end` is set,
/// until the pipeline reports an error or EOS. Returns `true` in that case.
async fn watch_bus(
    what: &str,
    bus: &gst::Bus,
    stop: &CancellationToken,
    secret: Option<&str>,
    stop_on_end: bool,
) -> bool {
    let mut tick = tokio::time::interval(Duration::from_millis(50));
    loop {
        tokio::select! {
            _ = stop.cancelled() => return false,
            _ = tick.tick() => {
                while let Some(msg) = bus.pop() {
                    if log_bus_message(what, &msg, secret) && stop_on_end {
                        return true;
                    }
                }
            }
        }
    }
}

fn spawn_gst_bus_logger(
    pipeline: &gst::Pipeline,
    stop: CancellationToken,
) -> std::io::Result<tokio::task::JoinHandle<()>> {
    let bus = pipeline
        .bus()
        .ok_or_else(|| std::io::Error::other("GStreamer pipeline has no bus"))?;
    Ok(tokio::spawn(async move {
        watch_bus("encoder", &bus, &stop, None, false).await;
        info!("gst bus logger stopped");
    }))
}

/// The shared screen capture: raw NV12 frames into `appsink name=rawsink`.
fn build_capture_pipeline(fps: i32) -> std::io::Result<(gst::Pipeline, gst_app::AppSink)> {
    let fps = fps.max(1);
    let w = 1280;
    let h = 720;

    let (src, src_factory) = if cfg!(target_os = "macos") {
        ("avfvideosrc capture-screen=true", "avfvideosrc")
    } else if cfg!(target_os = "windows") {
        (
            "d3d11screencapturesrc show-cursor=true ! d3d11convert ! d3d11download",
            "d3d11screencapturesrc",
        )
    } else {
        return Err(std::io::Error::other("Unsupported platform"));
    };

    if !gst_has_element(src_factory) {
        return Err(std::io::Error::other(format!(
            "Missing {src_factory}. Install GStreamer."
        )));
    }

    // LOW-LATENCY CAPTURE:
    // - videorate drop-only=true (never duplicates frames)
    // - queue with max-size-buffers=1
    // - appsink max-buffers=1 drop=true sync=false
    let desc = format!(
        r#"{src} !
            videoconvert !
            videoscale !
            videorate drop-only=true !
            video/x-raw,format=NV12,width={w},height={h},framerate={fps}/1 !
            queue leaky=downstream max-size-buffers=1 max-size-bytes=0 max-size-time=0 !
            appsink name=rawsink emit-signals=true sync=false max-buffers=1 drop=true
        "#
    );

    let pipeline = launch_pipeline("capture", &desc, None)?;

    let appsink = pipeline
        .by_name("rawsink")
        .ok_or_else(|| std::io::Error::other("appsink rawsink not found"))?
        .downcast::<gst_app::AppSink>()
        .map_err(|e| std::io::Error::other(format!("rawsink not AppSink: {e:?}")))?;

    Ok((pipeline, appsink))
}

/// Delay before rebuilding a failed RTMP pipeline; it doubles up to the
/// maximum, and resets after a broadcast that lasted longer than the maximum.
const RTMP_RETRY_MIN: Duration = Duration::from_secs(2);
const RTMP_RETRY_MAX: Duration = Duration::from_secs(60);

/// The RTMP broadcast: raw capture frames (`appsrc name=rawsrc`) encoded to
/// H264, muxed with AAC audio into FLV and pushed to the ingest server.
///
/// It is its own pipeline, fed from the capture hub like a viewer's encoder,
/// so an RTMP failure cannot stop the shared capture. `Ok(None)` means RTMP
/// cannot run on this host, which retrying does not change.
fn build_rtmp_pipeline(
    r: &RtmpBroadcaster,
    fps: i32,
) -> std::io::Result<Option<(gst::Pipeline, gst_app::AppSrc)>> {
    let fps = fps.max(1);

    // pick an H264 encoder for RTMP
    let (enc_name, enc_is_nv, enc_is_amf, enc_is_x264) = if gst_has_element("nvh264enc") {
        ("nvh264enc", true, false, false)
    } else if gst_has_element("amfh264enc") {
        ("amfh264enc", false, true, false)
    } else if gst_has_element("x264enc") {
        ("x264enc", false, false, true)
    } else {
        ("", false, false, false)
    };

    if enc_name.is_empty()
        || !gst_has_element("h264parse")
        || !gst_has_element("flvmux")
        || !gst_has_element("rtmpsink")
    {
        warn!("RTMP requested but missing encoder/parse/mux/sink; RTMP disabled.");
        return Ok(None);
    }
    if !crate::stream::is_gst_launch_safe(&r.ingest_url)
        || !crate::stream::is_gst_launch_safe(&r.stream_key)
    {
        warn!(
            "RTMP ingest_url/stream_key contains characters unsafe for a GStreamer \
             pipeline description; RTMP disabled."
        );
        return Ok(None);
    }

    let kbps = r.bitrate_kbps.unwrap_or(4500).max(300);
    let gop_s = r.gop_seconds.unwrap_or(2).max(1);
    let gop = (fps as u32).saturating_mul(gop_s).max(1); // seconds -> frames
    let location = format!(
        "{}/{} live=1",
        r.ingest_url.trim_end_matches('/'),
        r.stream_key
    );

    let enc_props = if enc_is_nv {
        format!(
            "{enc_name} name=rtmpenc rc-mode=cbr bitrate={kbps} bframes=0 gop-size={gop} preset=low-latency-hq tune=ultra-low-latency"
        )
    } else if enc_is_amf {
        format!(
            "{enc_name} name=rtmpenc usage=ultralowlatency rate-control=cbr bitrate={kbps} b-frames=0 gop-size={gop}"
        )
    } else if enc_is_x264 {
        // No byte-stream=true for RTMP/FLV, flvmux wants AVC
        format!(
            "{enc_name} name=rtmpenc bitrate={kbps} speed-preset=veryfast tune=zerolatency key-int-max={gop} bframes=0"
        )
    } else {
        format!("{enc_name} name=rtmpenc")
    };

    // AAC encoder selection
    let aac_enc = if gst_has_element("fdkaacenc") {
        Some("fdkaacenc bitrate=128000")
    } else if gst_has_element("faac") {
        Some("faac bitrate=128000")
    } else if gst_has_element("voaacenc") {
        Some("voaacenc bitrate=128000")
    } else if gst_has_element("avenc_aac") {
        Some("avenc_aac bitrate=128000")
    } else {
        None
    };

    let has_aacparse = gst_has_element("aacparse");

    let (audio_src, has_audio_src) = if cfg!(target_os = "windows") {
        ("wasapi2src loopback=true", gst_has_element("wasapi2src"))
    } else {
        ("autoaudiosrc", gst_has_element("autoaudiosrc"))
    };

    // If no real audio, send silence (some players choke on no audio track)
    let audio_branch = if let (Some(aac_enc), true) = (aac_enc, has_aacparse) {
        let audio_src = if has_audio_src {
            audio_src
        } else {
            "audiotestsrc wave=silence is-live=true"
        };
        format!(
            r#"
            {audio_src} !
                queue leaky=downstream max-size-buffers=8 max-size-bytes=0 max-size-time=0 !
                audioconvert !
                audioresample !
                audio/x-raw,rate=48000,channels=2 !
                {aac_enc} !
                aacparse !
                mux.
            "#
        )
    } else {
        warn!(
            "RTMP: No AAC encoder/aacparse available (fdkaacenc/faac/voaacenc/avenc_aac + aacparse). Telegram may not show the stream."
        );
        String::new()
    };

    // tighten queues for low latency
    let desc = format!(
        r#"appsrc name=rawsrc is-live=true format=time do-timestamp=true block=false max-bytes=0 !
            queue leaky=downstream max-size-buffers=2 max-size-bytes=0 max-size-time=0 !
            videoconvert !
            {enc_props} !
            h264parse config-interval=1 !
            video/x-h264,stream-format=avc,alignment=au !
            mux.

            {audio_branch}

            flvmux name=mux streamable=true !
                rtmpsink location="{location}" sync=false async=false
        "#
    );

    let pipeline = launch_pipeline("RTMP", &desc, Some(&r.stream_key))?;
    let appsrc = pipeline
        .by_name("rawsrc")
        .ok_or_else(|| std::io::Error::other("RTMP appsrc rawsrc not found"))?
        .downcast::<gst_app::AppSrc>()
        .map_err(|_| std::io::Error::other("RTMP rawsrc is not an AppSrc"))?;
    configure_raw_source(&appsrc)?;
    Ok(Some((pipeline, appsrc)))
}

/// Runs the RTMP broadcast for one capture hub until `stop` fires, rebuilding
/// the pipeline after a failure.
async fn run_rtmp(
    r: Arc<RtmpBroadcaster>,
    fps: i32,
    mut frames: broadcast::Receiver<CapturedFrame>,
    stop: CancellationToken,
) {
    let mut delay = RTMP_RETRY_MIN;
    loop {
        let (pipeline, appsrc) = match build_rtmp_pipeline(&r, fps) {
            Ok(Some(built)) => built,
            Ok(None) => return,
            Err(e) => {
                warn!("RTMP disabled: {e}");
                return;
            }
        };
        let started = Instant::now();
        let running = NullOnDrop::new(&pipeline);
        match pipeline.set_state(gst::State::Playing) {
            Ok(_) => {
                info!("RTMP broadcast started");
                feed_rtmp(&pipeline, &appsrc, &mut frames, &stop, &r.stream_key).await;
            }
            Err(e) => warn!("RTMP set_state(Playing) failed: {e:?}"),
        }
        running.disarm();
        stop_pipelines(vec![pipeline], 1500, Some(r.stream_key.clone())).await;

        if stop.is_cancelled() {
            return;
        }
        if started.elapsed() > RTMP_RETRY_MAX {
            delay = RTMP_RETRY_MIN;
        }
        warn!("RTMP broadcast stopped; retrying in {delay:?}");
        tokio::select! {
            _ = stop.cancelled() => return,
            _ = tokio::time::sleep(delay) => {}
        }
        delay = delay.saturating_mul(2).min(RTMP_RETRY_MAX);
        frames = frames.resubscribe();
    }
}

/// Pushes captured frames into the RTMP pipeline until it fails, the capture
/// hub closes, or `stop` fires.
async fn feed_rtmp(
    pipeline: &gst::Pipeline,
    appsrc: &gst_app::AppSrc,
    frames: &mut broadcast::Receiver<CapturedFrame>,
    stop: &CancellationToken,
    secret: &str,
) {
    let Some(bus) = pipeline.bus() else {
        return;
    };
    let mut pts_ns = 0;
    let mut tick = tokio::time::interval(Duration::from_millis(50));
    loop {
        tokio::select! {
            _ = stop.cancelled() => return,
            _ = tick.tick() => {
                while let Some(msg) = bus.pop() {
                    if log_bus_message("RTMP", &msg, Some(secret)) {
                        return;
                    }
                }
            }
            frame = frames.recv() => match frame {
                Ok(frame) => {
                    if let Err(e) = push_captured_frame(appsrc, &frame, &mut pts_ns) {
                        warn!("RTMP push failed: {e}");
                        return;
                    }
                }
                Err(broadcast::error::RecvError::Lagged(_)) => {}
                Err(broadcast::error::RecvError::Closed) => return,
            },
        }
    }
}

fn next_hub_id() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// The shared capture hub, started if there is none. Capture runs at the
/// server's configured frame rate; each viewer's encoder drops frames down to
/// its own rate.
async fn ensure_capture_hub(
    fps: i32,
    rtmp: Option<Arc<RtmpBroadcaster>>,
) -> std::io::Result<Arc<CaptureHub>> {
    let slot = capture_hub_slot();

    // fast path
    if let Some(h) = slot.read().await.as_ref().filter(|h| h.is_running()) {
        return Ok(h.clone());
    }

    // Check again and build under the write lock, so sessions starting
    // together share one hub instead of each starting a capture.
    let mut guard = slot.write().await;
    if let Some(h) = guard.as_ref() {
        if h.is_running() {
            return Ok(h.clone());
        }
        warn!("replacing a capture hub whose tasks have ended");
        drop(guard.take());
    }
    let hub = Arc::new(start_capture_hub(fps, rtmp)?);
    *guard = Some(hub.clone());
    info!("capture hub started");
    Ok(hub)
}

fn start_capture_hub(fps: i32, rtmp: Option<Arc<RtmpBroadcaster>>) -> std::io::Result<CaptureHub> {
    let (pipeline, appsink) = build_capture_pipeline(fps)?;
    let started = NullOnDrop::new(&pipeline);
    let (tx, _rx) = broadcast::channel::<CapturedFrame>(16);

    // appsink callback -> broadcast frames
    {
        let tx = tx.clone();
        appsink.set_callbacks(
            gst_app::AppSinkCallbacks::builder()
                .new_sample(move |sink| {
                    let sample = sink.pull_sample().map_err(|_| gst::FlowError::Eos)?;
                    let buffer = sample.buffer().ok_or(gst::FlowError::Error)?;
                    let caps = sample.caps().ok_or(gst::FlowError::Error)?.to_owned();
                    let map = buffer.map_readable().map_err(|_| gst::FlowError::Error)?;
                    let data = Bytes::copy_from_slice(map.as_slice());

                    let dur = buffer
                        .duration()
                        .map(|d| std::time::Duration::from_nanos(d.nseconds()))
                        .filter(|d| d.as_nanos() > 0)
                        .unwrap_or_else(|| std::time::Duration::from_millis(16));

                    let _ = tx.send(CapturedFrame { data, caps, dur });
                    Ok(gst::FlowSuccess::Ok)
                })
                .build(),
        );
    }

    pipeline
        .set_state(gst::State::Playing)
        .map_err(|e| std::io::Error::other(format!("capture set_state(Playing) failed: {e:?}")))?;

    let id = next_hub_id();
    let stop = CancellationToken::new();
    let bus = pipeline
        .bus()
        .ok_or_else(|| std::io::Error::other("capture pipeline has no bus"))?;
    let watch_stop = stop.child_token();
    let bus_handle = tokio::spawn(async move {
        if watch_bus("capture", &bus, &watch_stop, None, true).await {
            retire_capture_hub(id).await;
        }
    });
    // Ends on `stop`, sending EOS to the ingest server.
    if let Some(r) = rtmp {
        drop(tokio::spawn(run_rtmp(
            r,
            fps,
            tx.subscribe(),
            stop.child_token(),
        )));
    }

    started.disarm();
    Ok(CaptureHub {
        id,
        pipeline,
        stop,
        bus_handle,
        tx,
    })
}

/// Removes a hub whose capture failed from the slot, so the next session
/// builds a new one instead of subscribing to a dead pipeline.
async fn retire_capture_hub(id: u64) {
    let hub = {
        let mut slot = capture_hub_slot().write().await;
        if slot.as_ref().is_some_and(|h| h.id == id) {
            slot.take()
        } else {
            None
        }
    };
    if let Some(hub) = hub {
        warn!("capture pipeline failed; the next session restarts capture");
        stop_capture_hub(hub).await;
    }
}

/// Stops a hub off the async runtime. Its `Drop` then finds the pipeline NULL.
async fn stop_capture_hub(hub: Arc<CaptureHub>) {
    hub.stop.cancel();
    let task = tokio::task::spawn_blocking(move || {
        gst_stop_pipeline_graceful(&hub.pipeline, 1500, None);
        drop(hub);
    });
    if let Err(e) = task.await {
        warn!("capture stop task failed: {e}");
    }
}

// Keep at most two raw frames when an encoder falls behind capture. Drop the
// oldest queued frame so recovery favors current video instead of stale frames.
fn configure_raw_source(appsrc: &gst_app::AppSrc) -> std::io::Result<()> {
    if appsrc.find_property("max-buffers").is_none() || appsrc.find_property("leaky-type").is_none()
    {
        return Err(std::io::Error::other(
            "WebRTC capture requires GStreamer 1.20 or newer",
        ));
    }
    appsrc.set_property("block", false);
    appsrc.set_property("max-buffers", 2u64);
    appsrc.set_property("max-bytes", 0u64);
    appsrc.set_property_from_str("leaky-type", "downstream");
    Ok(())
}

// Per-user H264 encoder pipeline (appsrc -> encode -> appsink)
fn build_encoder_pipeline_h264_from_appsrc(
    ctrl: &StreamCtrl,
) -> std::io::Result<(GstStream, gst_app::AppSrc, mpsc::Receiver<gst::Sample>)> {
    let ctrl = ctrl.sanitized();
    let fps = ctrl.fps;
    let w = ctrl.width;
    let h = ctrl.height;

    // Encoder selection (macOS VideoToolbox first; keep fallbacks)
    let (enc_name, enc_is_vt, enc_is_nv, enc_is_amf, enc_is_x264) =
        if cfg!(target_os = "macos") && gst_has_element("vtenc_h264") {
            ("vtenc_h264", true, false, false, false)
        } else if gst_has_element("nvh264enc") {
            ("nvh264enc", false, true, false, false)
        } else if gst_has_element("amfh264enc") {
            ("amfh264enc", false, false, true, false)
        } else if gst_has_element("x264enc") {
            ("x264enc", false, false, false, true)
        } else {
            return Err(std::io::Error::other(
                "No H264 encoder found (vtenc_h264/nvh264enc/amfh264enc/x264enc).",
            ));
        };

    // LOW-LATENCY ENCODER PIPELINE:
    // - appsrc block=false (never stalls push loop)
    // - videorate drop-only=true (never duplicates)
    // - appsink max-buffers=1 drop=true sync=false
    let desc = format!(
        "appsrc name=rawsrc is-live=true format=time do-timestamp=true block=false max-bytes=0 !
         videoconvert !
         videoscale !
         videorate drop-only=true !
         capsfilter name=vcaps caps=video/x-raw,format=NV12,width={w},height={h},framerate={fps}/1 !
         identity name=ftap signal-handoffs=true silent=true !
         {enc_name} name=venc !
         h264parse config-interval=1 !
         capsfilter caps=video/x-h264,stream-format=byte-stream,alignment=au !
         identity name=keyreq silent=true !
         appsink name=hsink emit-signals=true sync=false max-buffers=1 drop=true"
    );

    let pipeline = launch_pipeline("encoder", &desc, None)?;

    let appsrc = pipeline
        .by_name("rawsrc")
        .ok_or_else(|| std::io::Error::other("appsrc rawsrc not found"))?
        .downcast::<gst_app::AppSrc>()
        .map_err(|e| std::io::Error::other(format!("rawsrc not AppSrc: {e:?}")))?;

    // Input caps arrive with each captured frame; `vcaps` alone selects the
    // user's output dimensions. Relabeling input bytes would corrupt frames.
    configure_raw_source(&appsrc)?;
    set_prop_int(appsrc.upcast_ref::<gst::Element>(), "min-latency", 0u64);
    set_prop_int(appsrc.upcast_ref::<gst::Element>(), "max-latency", 0u64);

    let capsfilter = pipeline
        .by_name("vcaps")
        .ok_or_else(|| std::io::Error::other("capsfilter vcaps not found"))?;

    let encoder = pipeline
        .by_name("venc")
        .ok_or_else(|| std::io::Error::other("encoder venc not found"))?;

    // The setters skip properties this encoder build lacks and never panic.
    let set_str = set_prop_from_str;
    let set_int = |el: &gst::Element, k: &str, v: u64| set_prop_int(el, k, v);
    let set_bool = |el: &gst::Element, k: &str, v: bool| {
        set_prop_from_str(el, k, if v { "true" } else { "false" })
    };

    // Encoder tuning
    let kbps = ctrl.bitrate_kbps as u64;
    let gop_frames = fps as u64; // 1s GOP by default

    if enc_is_vt {
        // vtenc_h264 takes kbps, like the other encoders.
        set_int(&encoder, "bitrate", kbps);

        // reduce latency
        set_bool(&encoder, "allow-frame-reordering", false);
        set_bool(&encoder, "realtime", true);

        // A keyframe at least every second, and at most two seconds apart.
        set_int(&encoder, "max-keyframe-interval", gop_frames);
        // nanoseconds
        set_int(&encoder, "max-keyframe-interval-duration", 2_000_000_000);
    } else if enc_is_nv {
        // Low-latency + stable CBR
        set_str(&encoder, "preset", "low-latency-hq");
        set_str(&encoder, "tune", "ultra-low-latency");

        // Rate control
        set_str(&encoder, "rc-mode", "cbr");
        set_int(&encoder, "bitrate", kbps);
        set_int(&encoder, "max-bitrate", kbps);

        // VBV buffer ~1s
        set_int(&encoder, "vbv-buffer-size", kbps);

        // GOP / B-frames
        set_int(&encoder, "gop-size", gop_frames);
        set_int(&encoder, "bframes", 0);

        // For WebRTC (Annex-B)
        set_bool(&encoder, "repeat-sequence-header", true);
        set_bool(&encoder, "zerolatency", true);

        // Keyframe interval variants
        set_int(&encoder, "iframeinterval", gop_frames);
        set_int(&encoder, "idrinterval", gop_frames);
    } else if enc_is_amf {
        set_str(&encoder, "usage", "ultralowlatency");
        set_str(&encoder, "rate-control", "cbr");
        set_int(&encoder, "bitrate", kbps);
        set_int(&encoder, "b-frames", 0);
        set_int(&encoder, "gop-size", gop_frames);
    } else if enc_is_x264 {
        set_int(&encoder, "bitrate", kbps);
        set_str(&encoder, "speed-preset", "veryfast");
        set_str(&encoder, "tune", "zerolatency");
        set_int(&encoder, "key-int-max", gop_frames);
        set_int(&encoder, "bframes", 0);

        // For WebRTC (Annex-B)
        set_bool(&encoder, "byte-stream", true);

        // reduce lookahead if present
        set_int(&encoder, "rc-lookahead", 0);
        set_bool(&encoder, "sync-lookahead", false);
    }

    // appsink -> channel
    let (sample_tx, sample_rx) = mpsc::channel::<gst::Sample>(32);

    let dropped_counter = Arc::new(AtomicU64::new(0));
    let dropped_counter_cb = dropped_counter.clone();

    let appsink = pipeline
        .by_name("hsink")
        .ok_or_else(|| std::io::Error::other("appsink hsink not found"))?
        .downcast::<gst_app::AppSink>()
        .map_err(|e| std::io::Error::other(format!("hsink not AppSink: {e:?}")))?;

    appsink.set_callbacks(
        gst_app::AppSinkCallbacks::builder()
            .new_sample(move |sink| {
                let sample = sink.pull_sample().map_err(|_| gst::FlowError::Eos)?;
                if sample_tx.try_send(sample).is_err() {
                    dropped_counter_cb.fetch_add(1, Ordering::Relaxed);
                }
                Ok(gst::FlowSuccess::Ok)
            })
            .build(),
    );

    // FPS counter (encoder pipeline)
    let ftap = pipeline
        .by_name("ftap")
        .ok_or_else(|| std::io::Error::other("identity ftap not found"))?;

    let frame_counter = Arc::new(AtomicU64::new(0));
    {
        let fc = frame_counter.clone();
        let _ = ftap.connect("handoff", false, move |_values| {
            fc.fetch_add(1, Ordering::Relaxed);
            None
        });
    }

    Ok((
        GstStream {
            pipeline,
            capsfilter: Some(capsfilter),
            encoder: Some(encoder),
            frame_counter,
            dropped_counter,
        },
        appsrc,
        sample_rx,
    ))
}

fn request_keyframe(pipeline: &gst::Pipeline) {
    let Some(keyreq) = pipeline.by_name("keyreq") else {
        return;
    };
    let Some(srcpad) = keyreq.static_pad("src") else {
        return;
    };

    let ev = gst_video::UpstreamForceKeyUnitEvent::builder()
        .all_headers(true)
        .build();

    if !srcpad.send_event(ev) {
        warn!("request_keyframe: send_event returned false");
    }
}

fn apply_ctrl(stream: &GstStream, ctrl: &StreamCtrl) -> std::io::Result<()> {
    let Some(capsfilter) = stream.capsfilter.as_ref() else {
        return Ok(());
    };
    let Some(encoder) = stream.encoder.as_ref() else {
        return Ok(());
    };

    let ctrl = ctrl.sanitized();
    let caps = gst::Caps::builder("video/x-raw")
        .field("format", "NV12")
        .field("width", ctrl.width)
        .field("height", ctrl.height)
        .field("framerate", gst::Fraction::new(ctrl.fps, 1))
        .build();

    // capsfilter property exists on capsfilter element
    capsfilter.set_property("caps", &caps);

    // bitrate knobs vary per encoder
    let kbps = ctrl.bitrate_kbps as u64;
    set_prop_int(encoder, "bitrate", kbps);
    set_prop_int(encoder, "max-bitrate", kbps);
    set_prop_int(encoder, "target-bitrate", kbps);

    Ok(())
}

// Audio pipeline (per-user, simplest)
fn build_pipeline_opus() -> std::io::Result<(GstStream, mpsc::Receiver<gst::Sample>)> {
    if cfg!(target_os = "windows") && !gst_has_element("wasapi2src") {
        return Err(std::io::Error::other(
            "Missing wasapi2src. Install GStreamer WASAPI plugins.",
        ));
    }
    if !cfg!(target_os = "windows") && !gst_has_element("autoaudiosrc") {
        return Err(std::io::Error::other(
            "Missing autoaudiosrc. Install GStreamer audio plugins.",
        ));
    }
    if !gst_has_element("opusenc") {
        return Err(std::io::Error::other(
            "Missing opusenc. Install gst-plugins-bad (or your Opus plugin set).",
        ));
    }
    if !gst_has_element("opusparse") {
        return Err(std::io::Error::other(
            "Missing opusparse. Install GStreamer plugins.",
        ));
    }

    let audio_src = if cfg!(target_os = "windows") {
        "wasapi2src loopback=true"
    } else {
        "autoaudiosrc"
    };

    // low latency:
    // - queue leaky
    // - appsink max-buffers small
    let pipeline_desc = format!(
        "{audio_src} !
        queue leaky=downstream max-size-buffers=8 max-size-bytes=0 max-size-time=0 !
        audioconvert !
        audioresample !
        audio/x-raw,rate=48000,channels=2 !
        opusenc bitrate=64000 frame-size=20 !
        opusparse !
        appsink name=asink emit-signals=true sync=false max-buffers=2 drop=true"
    );

    let pipeline = launch_pipeline("audio", &pipeline_desc, None)?;

    let (sample_tx, sample_rx) = mpsc::channel::<gst::Sample>(32);

    let dropped_counter = Arc::new(AtomicU64::new(0));
    let dropped_counter_cb = dropped_counter.clone();

    let appsink = pipeline
        .by_name("asink")
        .ok_or_else(|| std::io::Error::other("appsink asink not found"))?
        .downcast::<gst_app::AppSink>()
        .map_err(|e| std::io::Error::other(format!("asink not AppSink: {e:?}")))?;

    appsink.set_callbacks(
        gst_app::AppSinkCallbacks::builder()
            .new_sample(move |sink| {
                let sample = sink.pull_sample().map_err(|_| gst::FlowError::Eos)?;
                if sample_tx.try_send(sample).is_err() {
                    dropped_counter_cb.fetch_add(1, Ordering::Relaxed);
                }
                Ok(gst::FlowSuccess::Ok)
            })
            .build(),
    );

    Ok((
        GstStream {
            pipeline,
            capsfilter: None,
            encoder: None,
            frame_counter: Arc::new(AtomicU64::new(0)),
            dropped_counter,
        },
        sample_rx,
    ))
}

/// One encoded frame on its way to a peer connection's task.
struct MediaFrame {
    kind: MediaKind,
    data: Bytes,
    duration: Duration,
}

/// Where one kind of a session's encoded media goes: its peer's task.
#[derive(Clone)]
struct SampleTrack {
    kind: MediaKind,
    tx: mpsc::Sender<MediaFrame>,
}

impl SampleTrack {
    /// Queues one encoded frame and returns `false` once the peer is gone.
    /// A frame that finds the queue full is dropped, and the peer drops
    /// frames until it is connected, as a browser would; neither ends the
    /// stream.
    fn write(&self, data: &[u8], duration: Duration) -> bool {
        let frame = MediaFrame {
            kind: self.kind,
            data: Bytes::copy_from_slice(data),
            duration,
        };
        !matches!(
            self.tx.try_send(frame),
            Err(mpsc::error::TrySendError::Closed(_))
        )
    }
}

// Pumps
async fn pump_h264_samples(
    mut sample_rx: mpsc::Receiver<gst::Sample>,
    track: SampleTrack,
    ctrl_state: Arc<RwLock<StreamCtrl>>,
    stop: CancellationToken,
) -> std::io::Result<()> {
    loop {
        tokio::select! {
            _ = stop.cancelled() => {
                info!("pump_h264_samples cancelled");
                break;
            }
            opt = sample_rx.recv() => {
                let Some(sample) = opt else {
                    info!("sample_rx closed");
                    break;
                };

                let buffer = sample.buffer().ok_or_else(|| std::io::Error::other("no buffer"))?;
                let map = buffer.map_readable()
                    .map_err(|e| std::io::Error::other(format!("map buffer: {e}")))?;
                let data = map.as_slice();

                let fps = ctrl_state.read().await.fps.max(1) as u64;
                let dur = buffer.duration()
                    .map(|d| Duration::from_nanos(d.nseconds()))
                    .filter(|d| d.as_nanos() > 0)
                    .unwrap_or_else(|| Duration::from_nanos(1_000_000_000u64 / fps));

                if !track.write(data, dur) {
                    break;
                }
            }
        }
    }
    Ok(())
}

async fn pump_opus_samples(
    mut sample_rx: mpsc::Receiver<gst::Sample>,
    track: SampleTrack,
    stop: CancellationToken,
) -> std::io::Result<()> {
    let dur = Duration::from_millis(20);

    loop {
        tokio::select! {
            _ = stop.cancelled() => {
                info!("pump_opus_samples cancelled");
                break;
            }
            opt = sample_rx.recv() => {
                let Some(sample) = opt else {
                    info!("audio sample_rx closed");
                    break;
                };

                let buffer = sample.buffer().ok_or_else(|| std::io::Error::other("audio: no buffer"))?;
                let map = buffer.map_readable()
                    .map_err(|e| std::io::Error::other(format!("audio map buffer: {e}")))?;
                if !track.write(map.as_slice(), dur) {
                    break;
                }
            }
        }
    }

    Ok(())
}

// Start/stop runtime (per-user)
fn push_captured_frame(
    appsrc: &gst_app::AppSrc,
    frame: &CapturedFrame,
    pts_ns: &mut u64,
) -> std::io::Result<()> {
    if appsrc.caps().as_ref() != Some(&frame.caps) {
        appsrc.set_caps(Some(&frame.caps));
    }
    let dur_ns = (frame.dur.as_nanos() as u64).max(1);
    let mut buffer = gst::Buffer::from_slice(frame.data.to_vec());
    let writable = buffer
        .get_mut()
        .ok_or_else(|| std::io::Error::other("buffer not writable"))?;
    writable.set_duration(gst::ClockTime::from_nseconds(dur_ns));
    writable.set_pts(gst::ClockTime::from_nseconds(*pts_ns));
    writable.set_dts(gst::ClockTime::from_nseconds(*pts_ns));
    *pts_ns = pts_ns.saturating_add(dur_ns);
    appsrc
        .push_buffer(buffer)
        .map(|_| ())
        .map_err(std::io::Error::other)
}

/// Starts one session's media: its encoder pipelines fed from the shared
/// capture hub, the pumps into the peer's tracks, and the stats reporter.
/// Any failure stops what was already started.
async fn start_stream_runtime(
    ctx: &WsCtx,
    ctrl: StreamCtrl,
    video_track: SampleTrack,
    audio_track: SampleTrack,
) -> std::io::Result<StreamRuntime> {
    let ctrl_state = ctx.ctrl_state.clone();
    let outbox = ctx.outbox.clone();
    let keyframes = ctx.keyframes.clone();

    // Ensure shared capture hub exists
    let hub = ensure_capture_hub(ctx.capture_fps, ctx.rtmp.clone()).await?;
    let mut cap_rx = hub.tx.subscribe();
    drop(hub);

    // Build per-user encoder pipeline
    let (stream, appsrc, sample_rx) = build_encoder_pipeline_h264_from_appsrc(&ctrl)?;

    // From here on, dropping `rt` on an error stops the started pipelines
    // and tasks.
    let mut rt = StreamRuntime {
        stream,
        audio_stream: None,
        stop: CancellationToken::new(),
        tasks: Vec::new(),
    };
    rt.stream
        .pipeline
        .set_state(gst::State::Playing)
        .map_err(|e| std::io::Error::other(format!("encoder set_state(Playing) failed: {e:?}")))?;

    // audio pipeline per-user
    let (audio_stream, audio_rx) = build_pipeline_opus()?;
    let audio_stream = rt.audio_stream.insert(audio_stream);
    audio_stream
        .pipeline
        .set_state(gst::State::Playing)
        .map_err(|e| {
            std::io::Error::other(format!("audio gst set_state(Playing) failed: {e:?}"))
        })?;

    // request a keyframe early
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    request_keyframe(&rt.stream.pipeline);

    // bus logger
    let bus_handle = spawn_gst_bus_logger(&rt.stream.pipeline, rt.stop.child_token())?;
    rt.tasks.push(bus_handle);

    // keyframes the peer asks for (PLI/FIR, or on connecting)
    let keyframe_stop = rt.stop.child_token();
    let keyframe_pipeline = rt.stream.pipeline.clone();
    rt.tasks.push(tokio::spawn(async move {
        let mut last: Option<Instant> = None;
        loop {
            tokio::select! {
                _ = keyframe_stop.cancelled() => break,
                _ = keyframes.notified() => {
                    if last.is_none_or(|t| t.elapsed() >= KEYFRAME_MIN_INTERVAL) {
                        last = Some(Instant::now());
                        request_keyframe(&keyframe_pipeline);
                    }
                }
            }
        }
    }));

    // FPS reporter
    let fps_stop = rt.stop.child_token();
    let fc = rt.stream.frame_counter.clone();
    let dropped = rt.stream.dropped_counter.clone();
    rt.tasks.push(tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(1));
        loop {
            tokio::select! {
                _ = fps_stop.cancelled() => break,
                _ = tick.tick() => {
                    let frames = fc.swap(0, Ordering::Relaxed);
                    let dropped_samples = dropped.swap(0, Ordering::Relaxed);
                    outbox.send(WsMsg::ServerStats(ServerStats {
                        fps: frames as f64,
                        dropped_samples,
                    }));
                }
            }
        }
        info!("fps reporter stopped");
    }));

    // raw->appsrc pusher (per-user)
    let push_stop = rt.stop.child_token();
    rt.tasks.push(tokio::spawn(async move {
        let mut pts_ns: u64 = 0;
        loop {
            tokio::select! {
                _ = push_stop.cancelled() => break,
                msg = cap_rx.recv() => {
                    let frame = match msg {
                        Ok(frame) => frame,
                        // This encoder fell behind; continue with current frames.
                        Err(broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(broadcast::error::RecvError::Closed) => {
                            warn!("capture hub closed; no more video for this session");
                            break;
                        }
                    };
                    if let Err(e) = push_captured_frame(&appsrc, &frame, &mut pts_ns) {
                        warn!("appsrc.push_buffer failed: {e}");
                    }
                }
            }
        }
        info!("raw->appsrc push task ended");
    }));

    // h264 -> webrtc pump per-user
    let pump_stop = rt.stop.child_token();
    rt.tasks.push(tokio::spawn(async move {
        if let Err(e) = pump_h264_samples(sample_rx, video_track, ctrl_state, pump_stop).await {
            warn!("pump_h264_samples error: {e}");
        }
        info!("video pump task ended");
    }));

    // audio pump per-user
    let audio_pump_stop = rt.stop.child_token();
    rt.tasks.push(tokio::spawn(async move {
        if let Err(e) = pump_opus_samples(audio_rx, audio_track, audio_pump_stop).await {
            warn!("pump_opus_samples error: {e}");
        }
        info!("audio pump task ended");
    }));

    Ok(rt)
}

async fn stop_stream_runtime(mut rt: StreamRuntime) {
    rt.stop.cancel();
    stop_pipelines(rt.pipelines(), 1500, None).await;
    for task in std::mem::take(&mut rt.tasks) {
        let _ = task.await;
    }
    info!("stream runtime fully stopped");
}

// Events / callbacks

/// A peer connection's state, with the meaning of the browser's
/// `RTCPeerConnection.connectionState`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerConnectionState {
    New,
    Connecting,
    Connected,
    Disconnected,
    Failed,
    Closed,
}

/// A peer connection's ICE state, with the meaning of the browser's
/// `RTCPeerConnection.iceConnectionState`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IceConnectionState {
    New,
    Checking,
    Connected,
    Completed,
    Disconnected,
    Failed,
    Closed,
}

impl From<str0m::IceConnectionState> for IceConnectionState {
    fn from(state: str0m::IceConnectionState) -> Self {
        match state {
            str0m::IceConnectionState::New => Self::New,
            str0m::IceConnectionState::Checking => Self::Checking,
            str0m::IceConnectionState::Connected => Self::Connected,
            str0m::IceConnectionState::Completed => Self::Completed,
            str0m::IceConnectionState::Disconnected => Self::Disconnected,
        }
    }
}

/// Progress gathering the server's own ICE candidates: host candidates are
/// known at once, server-reflexive ones once the STUN servers answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IceGatheringState {
    New,
    Gathering,
    Complete,
}

#[derive(Debug, Clone)]
pub enum SessionEvent {
    WsAccepted {
        ws_id: u64,
    },
    WsClosed {
        ws_id: u64,
        reason: Option<String>,
    },
    WsProtocolError {
        ws_id: u64,
        message: String,
    },

    PcCreated {
        ws_id: u64,
        pc_id: u64,
    },
    PcClosed {
        ws_id: u64,
        pc_id: u64,
        reason: Option<String>,
    },

    PcState {
        ws_id: u64,
        pc_id: u64,
        state: PeerConnectionState,
    },
    IceState {
        ws_id: u64,
        pc_id: u64,
        state: IceConnectionState,
    },
    IceGatheringState {
        ws_id: u64,
        pc_id: u64,
        state: IceGatheringState,
    },

    DataChannelOpen {
        ws_id: u64,
        pc_id: u64,
        dc_id: u64,
        label: String,
    },

    StreamCtrlApplied {
        ws_id: u64,
        pc_id: Option<u64>,
        prev: StreamCtrl,
        next: StreamCtrl,
        restarted: bool,
    },
}

pub type SessionEventCallback = Arc<dyn Fn(SessionEvent) + Send + Sync + 'static>;

#[derive(Debug, Clone)]
pub enum DataChannelPayload {
    Text(String),
    Binary(Bytes),
}

pub type DataChannelMessageCallback =
    Arc<dyn Fn(u64 /*id*/, DataChannelPayload /*payload*/) + Send + Sync + 'static>;

// WS Context
#[derive(Clone)]
struct WsCtx {
    ws_id: u64,
    cfg: Arc<ServerConfig>,

    outbox: Outbox,

    ctrl_state: Arc<RwLock<StreamCtrl>>,
    /// Frame rate of the shared capture: the server's, never a client's.
    capture_fps: i32,
    /// The current peer connection.
    peer: Arc<Mutex<Option<PeerHandle>>>,
    /// Remote ICE candidates the current peer connection has taken.
    remote_candidates: Arc<AtomicUsize>,
    runtime: Arc<RwLock<Option<StreamRuntime>>>,
    track_slot: Arc<RwLock<Option<SampleTrack>>>,
    audio_track_slot: Arc<RwLock<Option<SampleTrack>>>,
    /// Keyframe requests from the peer to the session's encoder.
    keyframes: Arc<Notify>,
    /// Each peer task sends its `pc_id` here when it ends, so the session
    /// stops the media of a peer that failed or that the client closed.
    peer_exits: mpsc::UnboundedSender<u64>,

    pc_next_id: Arc<AtomicU64>,
    on_event: Option<SessionEventCallback>,

    dc_next_id: Arc<AtomicU64>,
    on_dc_message: Option<DataChannelMessageCallback>,

    last_keyreq_ms: Arc<AtomicU64>,
    last_bitrate_change_ms: Arc<AtomicU64>,

    rtmp: Option<Arc<RtmpBroadcaster>>,
}

/// Time a peer may take to connect, or to reconnect after losing its
/// connection, before it is failed and closed.
const PEER_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const PEER_RECONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// Time a closing peer may take to send its goodbyes.
const PEER_CLOSE_TIMEOUT: Duration = Duration::from_secs(2);
/// Encoded frames queued for a peer's task before new ones are dropped.
const PEER_MEDIA_QUEUE: usize = 64;
/// Consecutive socket errors after which a peer is failed.
const PEER_MAX_SOCKET_ERRORS: u32 = 100;
/// Largest UDP datagram a peer reads.
const PEER_MTU: usize = 2048;

enum PeerCmd {
    RemoteCandidate(Candidate),
    Close,
}

/// The session's side of one peer connection, whose str0m instance and
/// sockets are owned by its task. Dropping the handle closes the connection.
struct PeerHandle {
    pc_id: u64,
    cmds: mpsc::Sender<PeerCmd>,
    media: mpsc::Sender<MediaFrame>,
    task: Option<tokio::task::JoinHandle<()>>,
    /// The host candidate addresses the peer's sockets are bound to.
    local_addrs: Vec<SocketAddr>,
}

impl PeerHandle {
    fn track(&self, kind: MediaKind) -> SampleTrack {
        SampleTrack {
            kind,
            tx: self.media.clone(),
        }
    }

    /// Hands a trickled remote candidate to the peer; `false` if it is gone.
    fn add_remote_candidate(&self, candidate: Candidate) -> bool {
        self.cmds
            .try_send(PeerCmd::RemoteCandidate(candidate))
            .is_ok()
    }

    /// Closes the connection, letting the peer send its goodbyes (RTCP BYE,
    /// DTLS close_notify) for up to [`PEER_CLOSE_TIMEOUT`].
    async fn close(mut self) {
        let _ = self.cmds.try_send(PeerCmd::Close);
        if let Some(task) = self.task.take() {
            let abort = task.abort_handle();
            if tokio::time::timeout(PEER_CLOSE_TIMEOUT, task)
                .await
                .is_err()
            {
                abort.abort();
            }
        }
    }
}

/// Tells the session that a peer task ended, also when it was aborted.
struct PeerExit {
    pc_id: u64,
    tx: mpsc::UnboundedSender<u64>,
}

impl Drop for PeerExit {
    fn drop(&mut self) {
        let _ = self.tx.send(self.pc_id);
    }
}

/// Media the peer sends on one m-line: where, with which payload type, and
/// the RTP clock so far.
#[derive(Default)]
struct MediaOut {
    mid: Option<Mid>,
    pt: Option<Pt>,
    elapsed: Duration,
    /// Whether a frame was already dropped for lack of a negotiated codec.
    warned: bool,
}

impl MediaOut {
    /// The RTP time for a frame starting now, advancing the clock past it.
    fn advance(&mut self, duration: Duration, clock: Frequency) -> MediaTime {
        // Quantize the accumulated time once per timestamp so fractional
        // ticks from earlier frames still contribute to the clock.
        let scaled = self.elapsed.as_nanos() * u128::from(clock.get());
        let ticks = (scaled + 500_000_000) / 1_000_000_000;
        self.elapsed = self.elapsed.saturating_add(duration);
        MediaTime::new(u64::try_from(ticks).unwrap_or(u64::MAX), clock)
    }
}

/// One outstanding STUN binding request.
struct StunQuery {
    /// Index of the socket the request goes out on.
    socket: usize,
    server: SocketAddr,
    tx_id: [u8; 12],
    sent: u32,
    next_send: Instant,
}

/// Binding requests per STUN query before it is given up.
const STUN_ATTEMPTS: u32 = 4;
/// First retransmission delay; it doubles after each attempt.
const STUN_RTO: Duration = Duration::from_millis(500);
/// Time allowed to resolve one STUN server's name.
const STUN_RESOLVE_TIMEOUT: Duration = Duration::from_secs(2);
const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;
const STUN_DEFAULT_PORT: u16 = 3478;

/// Host and port of a `stun:` URL, or `None` for anything else (`stuns:`,
/// `turn:`, malformed). A `?transport=` suffix is ignored.
fn parse_stun_url(url: &str) -> Option<(String, u16)> {
    let rest = url.trim().strip_prefix("stun:")?;
    let rest = rest.split('?').next().unwrap_or_default();
    let (host, port) = if let Some(v6) = rest.strip_prefix('[') {
        let (host, after) = v6.split_once(']')?;
        match after {
            "" => (host, STUN_DEFAULT_PORT),
            _ => (host, after.strip_prefix(':')?.parse().ok()?),
        }
    } else {
        match rest.rsplit_once(':') {
            Some((host, port)) => (host, port.parse().ok()?),
            None => (rest, STUN_DEFAULT_PORT),
        }
    };
    (!host.is_empty() && !host.contains(['/', '@', ' '])).then(|| (host.to_owned(), port))
}

/// A STUN binding request (RFC 5389) with no attributes.
fn stun_binding_request(tx_id: &[u8; 12]) -> [u8; 20] {
    let mut msg = [0u8; 20];
    msg[0..2].copy_from_slice(&0x0001_u16.to_be_bytes());
    msg[4..8].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    msg[8..20].copy_from_slice(tx_id);
    msg
}

/// The mapped address in a successful binding response to `tx_id`, from
/// XOR-MAPPED-ADDRESS or else MAPPED-ADDRESS. `None` for anything else.
fn parse_stun_binding_response(msg: &[u8], tx_id: &[u8; 12]) -> Option<SocketAddr> {
    let header = msg.get(..20)?;
    if header[0..2] != 0x0101_u16.to_be_bytes()
        || header[4..8] != STUN_MAGIC_COOKIE.to_be_bytes()
        || header[8..20] != tx_id[..]
    {
        return None;
    }
    let len = usize::from(u16::from_be_bytes([header[2], header[3]]));
    let mut attrs = msg.get(20..20 + len)?;
    let mut mapped = None;
    while attrs.len() >= 4 {
        let kind = u16::from_be_bytes([attrs[0], attrs[1]]);
        let len = usize::from(u16::from_be_bytes([attrs[2], attrs[3]]));
        let value = attrs.get(4..4 + len)?;
        match kind {
            0x0020 => return stun_address(value, Some(tx_id)),
            0x0001 => mapped = stun_address(value, None),
            _ => {}
        }
        // Attribute values are padded to four bytes.
        attrs = attrs.get(4 + len.div_ceil(4) * 4..).unwrap_or_default();
    }
    mapped
}

/// Decodes a (XOR-)MAPPED-ADDRESS value; `tx_id` is given for the XOR form.
fn stun_address(value: &[u8], tx_id: Option<&[u8; 12]>) -> Option<SocketAddr> {
    let mut mask = [0u8; 16];
    if let Some(tx_id) = tx_id {
        mask[..4].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
        mask[4..].copy_from_slice(tx_id);
    }
    let port = u16::from_be_bytes([value.get(2)? ^ mask[0], value.get(3)? ^ mask[1]]);
    let unmask =
        |bytes: &[u8]| -> Vec<u8> { bytes.iter().zip(mask.iter()).map(|(b, m)| b ^ m).collect() };
    let ip = match *value.get(1)? {
        0x01 => {
            let o: [u8; 4] = unmask(value.get(4..8)?).try_into().ok()?;
            IpAddr::from(o)
        }
        0x02 => {
            let o: [u8; 16] = unmask(value.get(4..20)?).try_into().ok()?;
            IpAddr::from(o)
        }
        _ => return None,
    };
    Some(SocketAddr::new(ip, port))
}

/// Resolves the configured STUN servers.
async fn resolve_stun_servers(urls: &[String]) -> Vec<SocketAddr> {
    let mut servers = Vec::new();
    for url in urls {
        let Some((host, port)) = parse_stun_url(url) else {
            continue;
        };
        match tokio::time::timeout(
            STUN_RESOLVE_TIMEOUT,
            tokio::net::lookup_host((host.as_str(), port)),
        )
        .await
        {
            Ok(Ok(addrs)) => servers.extend(addrs),
            Ok(Err(e)) => warn!("STUN server {url}: {e}"),
            Err(_) => warn!("STUN server {url}: name lookup timed out"),
        }
    }
    servers
}

/// The addresses peers offer as host candidates: the source address of the
/// default IPv4 and IPv6 routes (a connected UDP socket reveals it; nothing
/// is sent), and IPv4 loopback for clients on this host.
fn host_candidate_ips() -> Vec<IpAddr> {
    let probes: [(SocketAddr, SocketAddr); 2] = [
        (
            (Ipv4Addr::UNSPECIFIED, 0).into(),
            // TEST-NET-1, never answered
            (Ipv4Addr::new(192, 0, 2, 1), 9).into(),
        ),
        (
            (Ipv6Addr::UNSPECIFIED, 0).into(),
            // documentation prefix, never answered
            (Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1), 9).into(),
        ),
    ];
    let mut ips = Vec::new();
    for (bind, probe) in probes {
        let Ok(socket) = std::net::UdpSocket::bind(bind) else {
            continue;
        };
        if socket.connect(probe).is_ok()
            && let Ok(local) = socket.local_addr()
            && !local.ip().is_unspecified()
            && !local.ip().is_loopback()
        {
            ips.push(local.ip());
        }
    }
    ips.push(IpAddr::V4(Ipv4Addr::LOCALHOST));
    ips
}

fn udp_bind_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

/// Binds one UDP socket per address in `ips`, all on the first port in
/// `min..=max` that is free on every one of them. Addresses this host cannot
/// bind at all are skipped.
fn bind_ice_sockets(min: u16, max: u16, ips: &[IpAddr]) -> std::io::Result<Vec<UdpSocket>> {
    for port in min..=max {
        let mut bound = Vec::new();
        let mut busy = false;
        for ip in ips {
            match std::net::UdpSocket::bind((*ip, port)) {
                Ok(socket) => bound.push(socket),
                Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
                    busy = true;
                    break;
                }
                Err(e) => debug!("ICE: cannot bind {ip}:{port}: {e}"),
            }
        }
        if busy || bound.is_empty() {
            continue;
        }
        return bound
            .into_iter()
            .map(|socket| {
                socket.set_nonblocking(true)?;
                UdpSocket::from_std(socket)
            })
            .collect();
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AddrInUse,
        format!("no free UDP port for ICE in {min}..={max}"),
    ))
}

/// Receives one datagram from whichever socket has one first: its length,
/// its source, and the index of the socket.
async fn recv_from_any(
    sockets: &[UdpSocket],
    buf: &mut [u8],
) -> std::io::Result<(usize, SocketAddr, usize)> {
    std::future::poll_fn(|cx| {
        for (i, socket) in sockets.iter().enumerate() {
            let mut read = tokio::io::ReadBuf::new(buf);
            match socket.poll_recv_from(cx, &mut read) {
                Poll::Ready(Ok(source)) => {
                    return Poll::Ready(Ok((read.filled().len(), source, i)));
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => {}
            }
        }
        Poll::Pending
    })
    .await
}

/// The payload type to send `codec` with on `mid`, as negotiated. For H264,
/// packetization mode 1 is preferred: the encoder's access units seldom fit
/// one packet.
fn negotiated_pt(rtc: &mut Rtc, mid: Mid, codec: Codec) -> Option<Pt> {
    let writer = rtc.writer(mid)?;
    let params: Vec<_> = writer
        .payload_params()
        .filter(|p| p.spec().codec == codec)
        .collect();
    params
        .iter()
        .find(|p| codec != Codec::H264 || p.spec().format.packetization_mode == Some(1))
        .or(params.first())
        .map(|p| p.pt())
}

/// Drives one str0m peer connection: its sockets, timers, STUN queries,
/// commands and media from the session, and the events it reports back.
struct PeerTask {
    rtc: Rtc,
    sockets: Vec<UdpSocket>,
    local_addrs: Vec<SocketAddr>,
    ws_id: u64,
    pc_id: u64,
    outbox: Outbox,
    on_event: Option<SessionEventCallback>,
    dc_next_id: Arc<AtomicU64>,
    on_dc_message: Option<DataChannelMessageCallback>,
    keyframes: Arc<Notify>,
    exits: mpsc::UnboundedSender<u64>,
    /// The remote's first m-line, for the candidates trickled to it.
    first_mid: Option<String>,
    stun_urls: Vec<String>,
    stun: Vec<StunQuery>,
    gathering: IceGatheringState,
    channels: HashMap<ChannelId, u64>,
    video: MediaOut,
    audio: MediaOut,
    state: PeerConnectionState,
    /// When the peer must be connected by, or fail.
    deadline: Option<Instant>,
}

impl PeerTask {
    fn emit(&self, event: SessionEvent) {
        if let Some(cb) = self.on_event.as_ref() {
            cb(event);
        }
    }

    fn set_state(&mut self, state: PeerConnectionState) {
        if self.state == state {
            return;
        }
        self.state = state;
        info!("[pc#{}] state: {state:?}", self.pc_id);
        self.emit(SessionEvent::PcState {
            ws_id: self.ws_id,
            pc_id: self.pc_id,
            state,
        });
        self.outbox
            .send(WsMsg::Info(format!("PC state: {state:?}")));
    }

    fn set_ice_state(&mut self, state: IceConnectionState) {
        info!("[pc#{}] ice conn state: {state:?}", self.pc_id);
        self.emit(SessionEvent::IceState {
            ws_id: self.ws_id,
            pc_id: self.pc_id,
            state,
        });
        self.outbox
            .send(WsMsg::Info(format!("ICE conn state: {state:?}")));
    }

    fn set_gathering(&mut self, state: IceGatheringState) {
        if self.gathering == state {
            return;
        }
        self.gathering = state;
        info!("[pc#{}] ice gathering state: {state:?}", self.pc_id);
        self.emit(SessionEvent::IceGatheringState {
            ws_id: self.ws_id,
            pc_id: self.pc_id,
            state,
        });
        self.outbox
            .send(WsMsg::Info(format!("ICE gathering: {state:?}")));
    }

    async fn run(
        mut self,
        mut cmds: mpsc::Receiver<PeerCmd>,
        mut media: mpsc::Receiver<MediaFrame>,
    ) {
        let _exit = PeerExit {
            pc_id: self.pc_id,
            tx: self.exits.clone(),
        };
        self.deadline = Some(Instant::now() + PEER_CONNECT_TIMEOUT);

        // STUN names resolve inside the loop, so ICE checks and commands are
        // answered meanwhile.
        self.set_gathering(IceGatheringState::Gathering);
        let stun_urls = std::mem::take(&mut self.stun_urls);
        let mut resolving = std::pin::pin!(resolve_stun_servers(&stun_urls));
        let mut resolved = false;

        let mut buf = vec![0u8; PEER_MTU];
        let mut socket_errors = 0;
        let mut media_open = true;
        let end = loop {
            let timeout = match self.drain().await {
                Ok(t) => t,
                Err(end) => break end,
            };
            let wake = std::iter::once(timeout)
                .chain(self.stun.iter().map(|q| q.next_send))
                .chain(self.deadline)
                .min()
                .unwrap_or(timeout);

            // Biased: control first, then network input, then timers, and
            // media last, so a busy encoder cannot starve the connection.
            tokio::select! {
                biased;

                cmd = cmds.recv() => match cmd {
                    Some(PeerCmd::RemoteCandidate(c)) => self.rtc.add_remote_candidate(c),
                    Some(PeerCmd::Close) | None => break PeerConnectionState::Closed,
                },

                received = recv_from_any(&self.sockets, &mut buf) => match received {
                    Ok((n, source, socket)) => {
                        socket_errors = 0;
                        if let Err(e) = self.receive(&buf[..n], source, socket) {
                            warn!("[pc#{}] input failed: {e}", self.pc_id);
                            break PeerConnectionState::Failed;
                        }
                    }
                    // UDP reports earlier ICMP errors here; they are not fatal.
                    Err(e) => {
                        socket_errors += 1;
                        debug!("[pc#{}] socket error: {e}", self.pc_id);
                        if socket_errors >= PEER_MAX_SOCKET_ERRORS {
                            break PeerConnectionState::Failed;
                        }
                    }
                },

                servers = &mut resolving, if !resolved => {
                    resolved = true;
                    self.start_stun(servers);
                }

                _ = tokio::time::sleep_until(wake.into()) => {
                    let now = Instant::now();
                    if self.deadline.is_some_and(|d| d <= now) {
                        warn!("[pc#{}] not connected in time ({:?})", self.pc_id, self.state);
                        break PeerConnectionState::Failed;
                    }
                    self.send_stun(now).await;
                    if let Err(e) = self.rtc.handle_input(Input::Timeout(now)) {
                        warn!("[pc#{}] timeout handling failed: {e}", self.pc_id);
                        break PeerConnectionState::Failed;
                    }
                }

                frame = media.recv(), if media_open => match frame {
                    Some(frame) => self.write_media(frame),
                    None => media_open = false,
                },
            }
        };
        self.shutdown(end).await;
    }

    /// Polls str0m until it asks for a timeout, sending its datagrams and
    /// handling its events. Returns that timeout, or the state to end in.
    async fn drain(&mut self) -> Result<Instant, PeerConnectionState> {
        loop {
            if !self.rtc.is_alive() {
                return Err(PeerConnectionState::Closed);
            }
            match self.rtc.poll_output() {
                Ok(Output::Timeout(t)) => return Ok(t),
                Ok(Output::Transmit(t)) => self.transmit(t).await,
                Ok(Output::Event(e)) => {
                    if let Some(end) = self.handle_event(e) {
                        return Err(end);
                    }
                }
                Err(e) => {
                    warn!("[pc#{}] {e}", self.pc_id);
                    return Err(PeerConnectionState::Failed);
                }
            }
        }
    }

    async fn transmit(&self, t: Transmit) {
        let socket = self
            .local_addrs
            .iter()
            .position(|a| *a == t.source)
            .and_then(|i| self.sockets.get(i));
        let Some(socket) = socket else {
            debug!("[pc#{}] no socket for {}", self.pc_id, t.source);
            return;
        };
        if let Err(e) = socket.send_to(&t.contents, t.destination).await {
            debug!("[pc#{}] send to {} failed: {e}", self.pc_id, t.destination);
        }
    }

    fn receive(
        &mut self,
        data: &[u8],
        source: SocketAddr,
        socket: usize,
    ) -> Result<(), str0m::RtcError> {
        let Some(&destination) = self.local_addrs.get(socket) else {
            return Ok(());
        };
        if self.stun_response(data, source, socket) {
            return Ok(());
        }
        // Anything that is not STUN, DTLS, RTP or RTCP is dropped.
        let Ok(contents) = DatagramRecv::try_from(data) else {
            return Ok(());
        };
        self.rtc.handle_input(Input::Receive(
            Instant::now(),
            Receive {
                proto: Protocol::Udp,
                source,
                destination,
                contents,
            },
        ))
    }

    /// Returns the event's terminal state, if it ends the connection.
    fn handle_event(&mut self, event: Event) -> Option<PeerConnectionState> {
        match event {
            Event::IceConnectionStateChange(state) => {
                self.set_ice_state(state.into());
                match state {
                    str0m::IceConnectionState::Checking => {
                        if self.state == PeerConnectionState::New {
                            self.set_state(PeerConnectionState::Connecting);
                        }
                    }
                    str0m::IceConnectionState::Disconnected => {
                        if self.state == PeerConnectionState::Connected {
                            self.set_state(PeerConnectionState::Disconnected);
                            self.deadline = Some(Instant::now() + PEER_RECONNECT_TIMEOUT);
                        }
                    }
                    str0m::IceConnectionState::Connected | str0m::IceConnectionState::Completed => {
                        if self.state == PeerConnectionState::Disconnected {
                            self.set_state(PeerConnectionState::Connected);
                            self.deadline = None;
                        }
                    }
                    str0m::IceConnectionState::New => {}
                }
            }
            Event::Connected => {
                self.set_state(PeerConnectionState::Connected);
                self.deadline = None;
                // A viewer can show nothing until its first keyframe.
                self.keyframes.notify_one();
            }
            Event::MediaAdded(added) => self.media_added(added),
            Event::KeyframeRequest(req) => {
                if Some(req.mid) == self.video.mid {
                    self.keyframes.notify_one();
                }
            }
            Event::ChannelOpen(id, label) => {
                let dc_id = self.dc_next_id.fetch_add(1, Ordering::Relaxed);
                self.channels.insert(id, dc_id);
                info!("[dc#{dc_id}] opened label={label}");
                self.emit(SessionEvent::DataChannelOpen {
                    ws_id: self.ws_id,
                    pc_id: self.pc_id,
                    dc_id,
                    label,
                });
            }
            Event::ChannelData(data) => {
                if let (Some(&dc_id), Some(cb)) =
                    (self.channels.get(&data.id), self.on_dc_message.as_ref())
                {
                    let payload = if data.binary {
                        DataChannelPayload::Binary(Bytes::from(data.data))
                    } else {
                        match String::from_utf8(data.data) {
                            Ok(text) => DataChannelPayload::Text(text),
                            Err(e) => DataChannelPayload::Binary(Bytes::from(e.into_bytes())),
                        }
                    };
                    cb(dc_id, payload);
                }
            }
            Event::ChannelClose(id) => {
                if let Some(dc_id) = self.channels.remove(&id) {
                    info!("[dc#{dc_id}] closed");
                }
            }
            Event::Closed => return Some(PeerConnectionState::Closed),
            _ => {}
        }
        None
    }

    /// Records the m-lines the client offered to receive on and the payload
    /// types negotiated for them.
    fn media_added(&mut self, added: MediaAdded) {
        if !matches!(added.direction, Direction::SendOnly | Direction::SendRecv) {
            return;
        }
        let (out, codec, name) = match added.kind {
            MediaKind::Video => (&mut self.video, Codec::H264, "video"),
            MediaKind::Audio => (&mut self.audio, Codec::Opus, "audio"),
        };
        if out.mid.is_some() {
            return;
        }
        out.mid = Some(added.mid);
        out.pt = negotiated_pt(&mut self.rtc, added.mid, codec);
        let msg = match out.pt {
            Some(pt) => format!("Negotiated {name} PT: {}", *pt),
            None => format!("The client accepts no {codec:?} {name}; it gets none"),
        };
        info!("[pc#{}] {msg}", self.pc_id);
        self.outbox.send(WsMsg::Info(msg));
    }

    fn write_media(&mut self, frame: MediaFrame) {
        let (out, clock) = match frame.kind {
            MediaKind::Video => (&mut self.video, Frequency::NINETY_KHZ),
            MediaKind::Audio => (&mut self.audio, Frequency::FORTY_EIGHT_KHZ),
        };
        let time = out.advance(frame.duration, clock);
        // Until ICE and DTLS are up, frames are dropped, as a browser would.
        if !self.rtc.is_connected() {
            return;
        }
        let (Some(mid), Some(pt)) = (out.mid, out.pt) else {
            if !out.warned {
                out.warned = true;
                debug!(
                    "[pc#{}] dropping {:?}: not negotiated",
                    self.pc_id, frame.kind
                );
            }
            return;
        };
        let Some(writer) = self.rtc.writer(mid) else {
            return;
        };
        if let Err(e) = writer.write(pt, Instant::now(), time, &frame.data[..]) {
            debug!("[pc#{}] writing {:?} failed: {e}", self.pc_id, frame.kind);
        }
    }

    /// Starts a binding request to each STUN server from each socket that can
    /// reach it; the first go out at the next timer.
    fn start_stun(&mut self, servers: Vec<SocketAddr>) {
        let now = Instant::now();
        for server in servers {
            for (socket, local) in self.local_addrs.iter().enumerate() {
                if local.is_ipv4() == server.is_ipv4()
                    && local.ip().is_loopback() == server.ip().is_loopback()
                {
                    self.stun.push(StunQuery {
                        socket,
                        server,
                        tx_id: rand::random(),
                        sent: 0,
                        next_send: now,
                    });
                }
            }
        }
        if self.stun.is_empty() {
            self.set_gathering(IceGatheringState::Complete);
        }
    }

    /// Sends the binding requests that are due and gives up on the queries
    /// that ran out of attempts.
    async fn send_stun(&mut self, now: Instant) {
        if self.stun.is_empty() {
            return;
        }
        self.stun
            .retain(|q| q.sent < STUN_ATTEMPTS || q.next_send > now);
        for q in self.stun.iter_mut().filter(|q| q.next_send <= now) {
            if let Some(socket) = self.sockets.get(q.socket)
                && let Err(e) = socket
                    .send_to(&stun_binding_request(&q.tx_id), q.server)
                    .await
            {
                debug!("[pc#{}] STUN to {} failed: {e}", self.pc_id, q.server);
            }
            q.next_send = now + STUN_RTO.saturating_mul(1 << q.sent);
            q.sent += 1;
        }
        if self.stun.is_empty() {
            self.set_gathering(IceGatheringState::Complete);
        }
    }

    /// Handles a datagram that answers one of our STUN queries; returns
    /// whether it did. The learned address becomes a server-reflexive
    /// candidate, trickled to the client.
    fn stun_response(&mut self, data: &[u8], source: SocketAddr, socket: usize) -> bool {
        let Some(i) = self.stun.iter().position(|q| {
            q.server == source
                && q.socket == socket
                && parse_stun_binding_response(data, &q.tx_id).is_some()
        }) else {
            return false;
        };
        let q = self.stun.swap_remove(i);
        let base = self.local_addrs[q.socket];
        if let Some(mapped) = parse_stun_binding_response(data, &q.tx_id)
            && mapped != base
        {
            match Candidate::server_reflexive(mapped, base, "udp") {
                Ok(candidate) => {
                    if let Some(added) = self.rtc.add_local_candidate(candidate) {
                        let wire = IceCandidateWire {
                            candidate: added.to_sdp_string(),
                            sdp_mid: self.first_mid.clone(),
                            sdp_mline_index: Some(0),
                            username_fragment: None,
                        };
                        self.outbox.send(WsMsg::Ice(wire));
                    }
                }
                Err(e) => debug!("[pc#{}] STUN mapped {mapped}: {e}", self.pc_id),
            }
        }
        if self.stun.is_empty() {
            self.set_gathering(IceGatheringState::Complete);
        }
        true
    }

    /// Closes the connection, sending what closing queues (RTCP BYE, DTLS
    /// close_notify), and reports the final state.
    async fn shutdown(&mut self, end: PeerConnectionState) {
        if self.rtc.is_alive() {
            if let Err(e) = self.rtc.close() {
                debug!("[pc#{}] close: {e}", self.pc_id);
            }
            // Bounded: closing produces a handful of datagrams.
            for _ in 0..1024 {
                match self.rtc.poll_output() {
                    Ok(Output::Transmit(t)) => self.transmit(t).await,
                    Ok(Output::Event(_)) => {}
                    Ok(Output::Timeout(_)) | Err(_) => break,
                }
            }
        }
        if end == PeerConnectionState::Failed {
            self.set_ice_state(IceConnectionState::Failed);
        } else {
            self.set_ice_state(IceConnectionState::Closed);
        }
        self.set_state(end);
    }
}

/// Starts a peer connection for a browser's offer, stores it in `ctx`, and
/// sends the answer. Returns the tracks the stream runtime writes to.
async fn negotiate(ctx: &WsCtx, offer_sdp: String) -> std::io::Result<(SampleTrack, SampleTrack)> {
    let offer = SdpOffer::from_sdp_string(&offer_sdp)
        .map_err(|e| std::io::Error::other(format!("offer parse: {e}")))?;
    let first_mid = offer_sdp
        .lines()
        .find_map(|l| l.trim().strip_prefix("a=mid:").map(str::to_owned));

    let _ = ctx
        .outbox
        .send(WsMsg::Info("Selected video codec: H264".into()));
    let _ = ctx
        .outbox
        .send(WsMsg::Info("Selected audio codec: Opus".into()));

    let mut rtc = RtcConfig::new()
        .clear_codecs()
        .enable_h264(true)
        .enable_opus(true, false)
        .build(Instant::now());

    let sockets = {
        // Holding the lock while binding keeps two sessions from probing the
        // same free port.
        let _bind = udp_bind_lock().lock().await;
        bind_ice_sockets(ctx.cfg.udp_min, ctx.cfg.udp_max, &host_candidate_ips())?
    };
    let mut local_addrs = Vec::with_capacity(sockets.len());
    for socket in &sockets {
        let addr = socket.local_addr()?;
        local_addrs.push(addr);
        match Candidate::host(addr, "udp") {
            Ok(candidate) => {
                rtc.add_local_candidate(candidate);
            }
            Err(e) => warn!("ICE: no host candidate for {addr}: {e}"),
        }
    }

    let answer = rtc
        .sdp_api()
        .accept_offer(offer)
        .map_err(|e| std::io::Error::other(format!("accept offer: {e}")))?;

    let pc_id = ctx.pc_next_id.fetch_add(1, Ordering::Relaxed);
    let (cmd_tx, cmd_rx) = mpsc::channel(MAX_REMOTE_CANDIDATES + 8);
    let (media_tx, media_rx) = mpsc::channel(PEER_MEDIA_QUEUE);
    let task = PeerTask {
        rtc,
        sockets,
        local_addrs: local_addrs.clone(),
        ws_id: ctx.ws_id,
        pc_id,
        outbox: ctx.outbox.clone(),
        on_event: ctx.on_event.clone(),
        dc_next_id: ctx.dc_next_id.clone(),
        on_dc_message: ctx.on_dc_message.clone(),
        keyframes: ctx.keyframes.clone(),
        exits: ctx.peer_exits.clone(),
        first_mid,
        stun_urls: ctx.cfg.stun_urls.clone(),
        stun: Vec::new(),
        gathering: IceGatheringState::New,
        channels: HashMap::new(),
        video: MediaOut::default(),
        audio: MediaOut::default(),
        state: PeerConnectionState::New,
        deadline: None,
    };
    let peer = PeerHandle {
        pc_id,
        cmds: cmd_tx,
        media: media_tx,
        task: Some(tokio::spawn(task.run(cmd_rx, media_rx))),
        local_addrs,
    };
    let tracks = (peer.track(MediaKind::Video), peer.track(MediaKind::Audio));

    // Stored before the answer goes out, so the client's first ICE
    // candidates find the peer.
    *ctx.peer.lock().await = Some(peer);

    if let Some(cb) = ctx.on_event.as_ref() {
        cb(SessionEvent::PcCreated {
            ws_id: ctx.ws_id,
            pc_id,
        });
    }

    ctx.outbox.send(WsMsg::Answer(answer.to_sdp_string()));
    Ok(tracks)
}

/// A trickled candidate from the client, or `Ok(None)` for one to skip:
/// the end-of-candidates marker, and mDNS (`.local`) names, which the server
/// cannot resolve (it learns those addresses from the client's checks).
fn parse_remote_candidate(candidate: &str) -> std::io::Result<Option<Candidate>> {
    let candidate = candidate.trim();
    let candidate = candidate.strip_prefix("a=").unwrap_or(candidate);
    if candidate.is_empty() {
        return Ok(None);
    }
    if candidate
        .split_whitespace()
        .nth(4)
        .is_some_and(|addr| addr.ends_with(".local"))
    {
        return Ok(None);
    }
    Candidate::from_sdp_string(candidate)
        .map(Some)
        .map_err(|e| std::io::Error::other(format!("bad ICE candidate: {e}")))
}

/// Stops the session's media after its peer connection ended on its own:
/// it failed to connect or reconnect, or the client closed it. A peer the
/// session has since replaced or closed is ignored.
async fn handle_peer_exit(ctx: &WsCtx, pc_id: u64) {
    let peer = {
        let mut slot = ctx.peer.lock().await;
        if slot.as_ref().is_none_or(|p| p.pc_id != pc_id) {
            return;
        }
        slot.take()
    };
    if let Some(rt) = ctx.runtime.write().await.take() {
        stop_stream_runtime(rt).await;
    }
    *ctx.track_slot.write().await = None;
    *ctx.audio_track_slot.write().await = None;
    if let Some(cb) = ctx.on_event.as_ref() {
        cb(SessionEvent::PcClosed {
            ws_id: ctx.ws_id,
            pc_id,
            reason: Some("peer connection ended".into()),
        });
    }
    // The task has ended; this only joins it.
    if let Some(peer) = peer {
        peer.close().await;
    }
    ctx.outbox.send(WsMsg::Info(
        "Peer connection ended; streaming stopped. Send a new Offer to restart.".into(),
    ));
}

/// Handle websocket JSON message
async fn handle_ws_json(ctx: WsCtx, text: &str) -> std::io::Result<()> {
    let m: WsMsg =
        serde_json::from_str(text).map_err(|e| std::io::Error::other(format!("Bad JSON: {e}")))?;

    match m {
        WsMsg::Offer(offer_sdp) => {
            // stop previous runtime
            if let Some(old) = ctx.runtime.write().await.take() {
                stop_stream_runtime(old).await;
            }

            // close previous peer + emit PcClosed
            if let Some(old_peer) = ctx.peer.lock().await.take() {
                if let Some(cb) = ctx.on_event.as_ref() {
                    cb(SessionEvent::PcClosed {
                        ws_id: ctx.ws_id,
                        pc_id: old_peer.pc_id,
                        reason: Some("replaced by new Offer".into()),
                    });
                }
                old_peer.close().await;
            }
            *ctx.track_slot.write().await = None;
            *ctx.audio_track_slot.write().await = None;
            ctx.remote_candidates.store(0, Ordering::Relaxed);

            let (video_track, audio_track) = negotiate(&ctx, offer_sdp).await?;

            // Start per-user runtime
            let ctrl_now = ctx.ctrl_state.read().await.clone();
            let rt = start_stream_runtime(&ctx, ctrl_now, video_track.clone(), audio_track.clone())
                .await?;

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
            let loss = st.loss.unwrap_or(0.0);
            let avail = st.available_in_bps.unwrap_or(f64::INFINITY);

            // Keyframe on loss (rate-limited)
            if loss > 0.02 {
                let now_ms = utc_ms_now();
                let last = ctx.last_keyreq_ms.load(Ordering::Relaxed);
                if now_ms.saturating_sub(last) >= 800 {
                    ctx.last_keyreq_ms.store(now_ms, Ordering::Relaxed);
                    if let Some(rt) = ctx.runtime.read().await.as_ref() {
                        request_keyframe(&rt.stream.pipeline);
                    }
                }
            }

            // Bitrate adaptation on bandwidth (rate-limited)
            let now_ms = utc_ms_now();
            let last = ctx.last_bitrate_change_ms.load(Ordering::Relaxed);
            if now_ms.saturating_sub(last) >= 1200 {
                let target_kbps = ctx.ctrl_state.read().await.bitrate_kbps.max(300);
                let target_bps = (target_kbps as f64) * 1000.0;

                let low = avail < 1.15 * target_bps;
                let critical = avail < 0.90 * target_bps;

                if critical || low {
                    let mut stc = ctx.ctrl_state.write().await;
                    let old = stc.bitrate_kbps;
                    let factor = if critical { 0.75 } else { 0.85 };
                    stc.bitrate_kbps = ((stc.bitrate_kbps as f64) * factor).round() as i32;
                    stc.bitrate_kbps = stc.bitrate_kbps.clamp(600, 12_000);
                    let new = stc.bitrate_kbps;
                    drop(stc);

                    if new != old {
                        ctx.last_bitrate_change_ms.store(now_ms, Ordering::Relaxed);
                        if let Some(rt) = ctx.runtime.read().await.as_ref() {
                            let _ = apply_ctrl(&rt.stream, &*ctx.ctrl_state.read().await);
                        }
                    }
                } else if avail > 1.6 * target_bps {
                    let mut stc = ctx.ctrl_state.write().await;
                    let old = stc.bitrate_kbps;
                    stc.bitrate_kbps = ((stc.bitrate_kbps as f64) * 1.10).round() as i32;
                    stc.bitrate_kbps = stc.bitrate_kbps.clamp(600, 12_000);
                    let new = stc.bitrate_kbps;
                    drop(stc);

                    if new != old {
                        ctx.last_bitrate_change_ms.store(now_ms, Ordering::Relaxed);
                        if let Some(rt) = ctx.runtime.read().await.as_ref() {
                            let _ = apply_ctrl(&rt.stream, &*ctx.ctrl_state.read().await);
                        }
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
            let need_restart = ctrl_needs_restart(&prev, &next);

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
                let _ = ctx.outbox.send(WsMsg::Info(
                    "CTRL requires restart (size/fps changed)".into(),
                ));

                if let Some(old) = ctx.runtime.write().await.take() {
                    stop_stream_runtime(old).await;
                }

                let Some(video_track) = ctx.track_slot.read().await.clone() else {
                    let _ = ctx.outbox.send(WsMsg::Error(
                        "Cannot restart: track not initialized. Send Offer first.".into(),
                    ));
                    return Ok(());
                };
                let Some(audio_track) = ctx.audio_track_slot.read().await.clone() else {
                    let _ = ctx.outbox.send(WsMsg::Error(
                        "Cannot restart: audio track not initialized. Send Offer first.".into(),
                    ));
                    return Ok(());
                };

                let rt = start_stream_runtime(&ctx, next.clone(), video_track, audio_track).await?;
                *ctx.runtime.write().await = Some(rt);

                let _ = ctx.outbox.send(WsMsg::Info(format!(
                    "CTRL applied with restart: {}x{}@{} bitrate={}kbps",
                    next.width, next.height, next.fps, next.bitrate_kbps
                )));
            } else if let Some(rt) = ctx.runtime.read().await.as_ref() {
                if let Err(e) = apply_ctrl(&rt.stream, &next) {
                    let _ = ctx
                        .outbox
                        .send(WsMsg::Error(format!("apply_ctrl failed: {e}")));
                } else {
                    request_keyframe(&rt.stream.pipeline);
                    let _ = ctx.outbox.send(WsMsg::Info(format!(
                        "CTRL applied: {}x{}@{} bitrate={}kbps",
                        next.width, next.height, next.fps, next.bitrate_kbps
                    )));
                }
            } else {
                let _ = ctx.outbox.send(WsMsg::Error(
                    "CTRL received but stream is not running".into(),
                ));
            }
        }

        _ => {}
    }

    Ok(())
}

// Public service
pub struct Server {
    cfg: ServerConfig,
    initial_ctrl: StreamCtrl,
    index: Option<Bytes>,

    dc_next_id: Arc<AtomicU64>,
    on_dc_message: Option<DataChannelMessageCallback>,

    ws_next_id: Arc<AtomicU64>,
    pc_next_id: Arc<AtomicU64>,
    on_event: Option<SessionEventCallback>,

    rtmp: Option<Arc<RtmpBroadcaster>>,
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
        if cfg.auth_token.is_none() && cfg.allowed_origins.is_empty() {
            warn!(
                "WebRTC signaling is UNAUTHENTICATED (no auth_token, no allowed_origins): \
                 any client that can reach this port can start live screen/audio capture, \
                 and any web page can open a cross-site WebSocket to it. Set \
                 ServerConfig.auth_token and/or allowed_origins before exposing beyond loopback."
            );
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
        }
    }

    /// Authorize a WS signaling upgrade before it can start capture.
    ///
    /// Enforces (in order) the `Origin` allow-list and the shared-secret token.
    /// The concurrent-session cap is enforced by [`SessionSlot::try_acquire`].
    /// Returns `Err((status, reason))` on rejection.
    fn authorize_ws<S: Session>(&self, session: &S) -> Result<(), (http::StatusCode, String)> {
        // 1) Origin allow-list — blocks cross-site WebSocket hijacking.
        if !self.cfg.allowed_origins.is_empty() {
            match session
                .req_header(&http::header::ORIGIN)
                .and_then(|v| v.to_str().ok().map(str::to_owned))
            {
                Some(o) if self.cfg.allowed_origins.iter().any(|a| a == &o) => {}
                Some(o) => {
                    return Err((
                        http::StatusCode::FORBIDDEN,
                        format!("origin not allowed: {o}"),
                    ));
                }
                None => {
                    return Err((http::StatusCode::FORBIDDEN, "missing Origin header".into()));
                }
            }
        }

        // 2) Shared-secret token (constant-time compare).
        if let Some(expected) = self.cfg.auth_token.as_deref() {
            match ws_token_from_request(session) {
                Some(tok) if ct_eq(tok.as_bytes(), expected.as_bytes()) => {}
                _ => {
                    return Err((
                        http::StatusCode::UNAUTHORIZED,
                        "invalid or missing token".into(),
                    ));
                }
            }
        }

        Ok(())
    }

    pub fn set_on_dc_message(&mut self, cb: DataChannelMessageCallback) {
        self.on_dc_message = Some(cb);
    }

    pub fn set_on_event(&mut self, cb: SessionEventCallback) {
        self.on_event = Some(cb);
    }
}

#[async_trait::async_trait(?Send)]
impl HAsyncService for Server {
    async fn call<S: Session>(&self, session: &mut S) -> std::io::Result<()> {
        if !session.is_ws() {
            if let Some(index) = self.index.clone() {
                return session
                    .status_code(http::StatusCode::OK)
                    .header(
                        http::header::CONTENT_LENGTH,
                        http::HeaderValue::from_str(&index.len().to_string()).map_err(|e| {
                            std::io::Error::other(format!("Invalid header value: {e}"))
                        })?,
                    )?
                    .body(index)
                    .eom_async()
                    .await;
            }
            session
                .status_code(http::StatusCode::NOT_FOUND)
                .body(bytes::Bytes::from_static(b"WebRTC index page not found"))
                .eom_async()
                .await?;
            return Ok(());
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
        let Some(slot) = SessionSlot::try_acquire(self.cfg.max_sessions) else {
            let max = self.cfg.max_sessions;
            let peer = *session.peer_addr();
            warn!("rejected WS signaling upgrade from {peer}: session limit reached ({max})");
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

            last_keyreq_ms: Arc::new(AtomicU64::new(0)),
            last_bitrate_change_ms: Arc::new(AtomicU64::new(0)),

            rtmp: self.rtmp.clone(),
        };

        outbox.send(WsMsg::Info("WS connected".into()));

        // Wrap the loop so the cleanup below runs on EVERY exit path, including the
        // `?` early-returns on abnormal disconnect / write errors. Without this,
        // the session slot is never released and the shared capture hub is never torn
        // down — the host's screen keeps being captured after the client vanishes.
        let loop_result: std::io::Result<()> = async {
        loop {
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

                Some(pc_id) = peer_exits_rx.recv() => handle_peer_exit(&ctx, pc_id).await,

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
                    match code {
                        OpCode::Ping => ws_send(session, OpCode::Pong, payload).await?,
                        OpCode::Pong => {}
                        OpCode::Close => {
                            ws_send(session, OpCode::Close, payload).await?;
                            break;
                        }
                        OpCode::Text => {
                            let text = std::str::from_utf8(&payload).map_err(std::io::Error::other)?;
                            if let Err(e) = handle_ws_json(ctx.clone(), text).await {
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

        // Cleanup: stop runtime first
        if let Some(rt) = runtime.write().await.take() {
            stop_stream_runtime(rt).await;
        }

        // Cleanup: close peer + emit PcClosed
        if let Some(peer) = peer.lock().await.take() {
            if let Some(cb) = on_event.as_ref() {
                cb(SessionEvent::PcClosed {
                    ws_id,
                    pc_id: peer.pc_id,
                    reason: Some("call() cleanup".into()),
                });
            }
            peer.close().await;
        }

        // Free the session slot; the last session out stops the capture hub.
        drop(slot);

        // Surface any error the loop exited with, now that teardown has completed.
        loop_result
    }
}

/// Writes one WS frame, failing if the client does not take it within
/// [`WS_WRITE_TIMEOUT`], so a client that stops reading cannot hold the
/// session (and its capture) open.
async fn ws_send<S: Session>(session: &mut S, op: OpCode, payload: Bytes) -> std::io::Result<()> {
    tokio::time::timeout(WS_WRITE_TIMEOUT, session.ws_write_async(op, payload, true))
        .await
        .map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::TimedOut, "signalling write timed out")
        })?
}

impl HFactory for Server {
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
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/stream/webrtc_tests.rs"]
pub mod tests;
