//! One session's media: its encoder, the pumps into its peer's tracks, and
//! the stats it reports.

use super::audio::{
    AUDIO_HUBS, AudioHub, AudioPacket, audio_enabled, opus_subscriber, subscribe_opus,
};
use super::capture::{
    CAPTURE_HUBS, CaptureHub, CapturedFrame, capture_subscriber, push_captured_frame,
    subscribe_capture,
};
use super::config::StreamCtrl;
use super::control::KeyframeThrottle;
use super::encoder::{GstStream, build_encoder_pipeline_h264_from_appsrc, request_keyframe};
use super::gst_util::{
    set_null_detached, spawn_gst_bus_logger, start_pipeline_blocking, stop_pipelines,
};
use super::hub::{Feed, FeedEvent, HubLease};
use super::signalling::{Outbox, ServerStats, WsCtx, WsMsg};
use bytes::Bytes;
use gstreamer as gst;
use gstreamer_app as gst_app;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};
use str0m::media::MediaKind;
use tokio::sync::{RwLock, mpsc};
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

/// One session's media: its encoder pipeline and the tasks that feed and
/// drain it. Dropping it cancels the tasks and stops the pipeline.
pub(super) struct StreamRuntime {
    // video: encoder pipeline
    pub(super) stream: GstStream,
    /// The settings the encoder pipeline was built with.
    pub(super) ctrl: StreamCtrl,
    // cancels every task below
    pub(super) stop: CancellationToken,
    // capture pusher, encoder and audio pumps, stats reporter and bus logger
    pub(super) tasks: Vec<tokio::task::JoinHandle<()>>,
    /// Keeps the shared capture running until this runtime is gone.
    pub(super) _lease: HubLease<CaptureHub>,
    /// Keeps the shared audio running; `None` when audio is disabled or
    /// could not start.
    pub(super) _audio_lease: Option<HubLease<AudioHub>>,
}

impl Drop for StreamRuntime {
    fn drop(&mut self) {
        self.stop.cancel();
        for task in &self.tasks {
            task.abort();
        }
        // After `stop_stream_runtime` the pipeline is already NULL and this
        // does nothing; otherwise it stops it off the async runtime.
        set_null_detached(&self.stream.pipeline);
    }
}

/// One encoded frame on its way to a peer connection's task.
pub(super) struct MediaFrame {
    pub(super) kind: MediaKind,
    pub(super) data: Bytes,
    pub(super) duration: Duration,
}

/// Where one kind of a session's encoded media goes: its peer's task.
#[derive(Clone)]
pub(super) struct SampleTrack {
    pub(super) kind: MediaKind,
    pub(super) tx: mpsc::Sender<MediaFrame>,
}

impl SampleTrack {
    /// Queues one encoded frame and returns `false` once the peer is gone.
    /// A frame that finds the queue full is dropped, and the peer drops
    /// frames until it is connected, as a browser would; neither ends the
    /// stream.
    pub(super) fn write(&self, data: &[u8], duration: Duration) -> bool {
        self.send(Bytes::copy_from_slice(data), duration)
    }

    /// [`Self::write`] for bytes the caller already owns, which the frame
    /// then shares instead of copying.
    fn send(&self, data: Bytes, duration: Duration) -> bool {
        let frame = MediaFrame {
            kind: self.kind,
            data,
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

/// Sends the shared audio's Opus packets to one viewer's audio track until
/// `stop` fires or the peer is gone. When the audio hub stops, the feed
/// rejoins it with backoff; the viewer's video is unaffected meanwhile.
async fn pump_opus(mut feed: Feed<AudioPacket>, track: SampleTrack, stop: CancellationToken) {
    while let Some(event) = feed.next(&stop).await {
        match event {
            FeedEvent::Item(packet) => {
                if !track.send(packet.data, packet.duration) {
                    break;
                }
            }
            FeedEvent::Lost => warn!("audio capture stopped; restarting it for this session"),
            FeedEvent::Joined => info!("audio capture restarted"),
            FeedEvent::RetryFailed(e, delay) => {
                warn!("audio restart failed: {e}; retrying in {delay:?}");
            }
        }
    }
    info!("audio pump task ended");
}

/// Starts one session's media: its encoder pipelines fed from the shared
/// capture hub, the pumps into the peer's tracks, and the stats reporter.
/// Any failure stops what was already started. Pipelines are built and
/// started on the blocking pool. Audio is optional: if it cannot start, the
/// session streams video only.
pub(super) async fn start_stream_runtime(
    ctx: &WsCtx,
    ctrl: StreamCtrl,
    video_track: SampleTrack,
    audio_track: SampleTrack,
) -> std::io::Result<StreamRuntime> {
    let ctrl_state = ctx.ctrl_state.clone();
    let outbox = ctx.outbox.clone();
    let keyframes = ctx.keyframes.clone();

    // Taken before the hub is started, so the hub cannot be stopped as idle
    // between starting and this runtime existing.
    let lease = CAPTURE_HUBS.lease();
    let capture = subscribe_capture(ctx.capture_fps).await?;

    // Build and start the per-user encoder pipeline
    let build_ctrl = ctrl.clone();
    let (_, (stream, appsrc, sample_rx)) = start_pipeline_blocking("encoder", move || {
        let (stream, appsrc, sample_rx) = build_encoder_pipeline_h264_from_appsrc(&build_ctrl)?;
        Ok((stream.pipeline.clone(), (stream, appsrc, sample_rx)))
    })
    .await?;

    // From here on, dropping `rt` on an error stops the started pipelines
    // and tasks.
    let mut rt = StreamRuntime {
        stream,
        ctrl,
        stop: CancellationToken::new(),
        tasks: Vec::new(),
        _lease: lease,
        _audio_lease: None,
    };

    // The shared audio, if configured; the lease is taken before the hub
    // starts, as for capture, and dropped again if it cannot start.
    let audio = if audio_enabled(&ctx.cfg.audio) {
        let audio_lease = AUDIO_HUBS.lease();
        match subscribe_opus(ctx.cfg.audio.clone()).await {
            Ok(subscription) => {
                rt._audio_lease = Some(audio_lease);
                Some(Feed::joined(
                    opus_subscriber(ctx.cfg.audio.clone()),
                    subscription,
                ))
            }
            Err(e) => {
                warn!("audio unavailable, streaming video only: {e}");
                outbox.send(WsMsg::Info(format!(
                    "Audio unavailable ({e}); streaming video only"
                )));
                None
            }
        }
    } else {
        None
    };

    // bus logger
    let bus_handle = spawn_gst_bus_logger(&rt.stream.pipeline, rt.stop.child_token())?;
    rt.tasks.push(bus_handle);

    // Keyframes: one early, once the encoder has its first frames, then the
    // ones the peer (PLI/FIR, connecting) or the session asks for, at most
    // one per KEYFRAME_MIN_INTERVAL.
    let keyframe_stop = rt.stop.child_token();
    let keyframe_pipeline = rt.stream.pipeline.clone();
    rt.tasks.push(tokio::spawn(async move {
        tokio::select! {
            _ = keyframe_stop.cancelled() => return,
            _ = tokio::time::sleep(Duration::from_millis(50)) => {}
        }
        // Not throttled against: the peer usually has not connected yet and
        // drops this keyframe, so the one connecting asks for must follow.
        request_keyframe(&keyframe_pipeline);
        let mut throttle = KeyframeThrottle::default();
        loop {
            tokio::select! {
                _ = keyframe_stop.cancelled() => break,
                _ = keyframes.notified() => {
                    if throttle.allow(Instant::now()) {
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
    let stats_outbox = outbox.clone();
    rt.tasks.push(tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(1));
        loop {
            tokio::select! {
                _ = fps_stop.cancelled() => break,
                _ = tick.tick() => {
                    let frames = fc.swap(0, Ordering::Relaxed);
                    let dropped_samples = dropped.swap(0, Ordering::Relaxed);
                    stats_outbox.send(WsMsg::ServerStats(ServerStats {
                        fps: frames as f64,
                        dropped_samples,
                    }));
                }
            }
        }
        info!("fps reporter stopped");
    }));

    // raw->appsrc pusher (per-user); rejoins the capture when it fails
    let push_stop = rt.stop.child_token();
    let feed = Feed::joined(capture_subscriber(ctx.capture_fps), capture);
    rt.tasks.push(tokio::spawn(push_capture(
        appsrc,
        feed,
        outbox.clone(),
        push_stop,
    )));

    // h264 -> webrtc pump per-user
    let pump_stop = rt.stop.child_token();
    rt.tasks.push(tokio::spawn(async move {
        if let Err(e) = pump_h264_samples(sample_rx, video_track, ctrl_state, pump_stop).await {
            warn!("pump_h264_samples error: {e}");
        }
        info!("video pump task ended");
    }));

    // shared audio -> this viewer's audio track
    if let Some(feed) = audio {
        let audio_pump_stop = rt.stop.child_token();
        rt.tasks
            .push(tokio::spawn(pump_opus(feed, audio_track, audio_pump_stop)));
    }

    Ok(rt)
}

/// Feeds captured frames into one viewer's encoder until `stop`. When the
/// shared capture stops (it failed and was retired), the viewer is told and
/// the feed restarts the capture, retrying with backoff.
async fn push_capture(
    appsrc: gst_app::AppSrc,
    mut feed: Feed<CapturedFrame>,
    outbox: Outbox,
    stop: CancellationToken,
) {
    let mut pts_ns: u64 = 0;
    while let Some(event) = feed.next(&stop).await {
        match event {
            FeedEvent::Item(frame) => {
                if let Err(e) = push_captured_frame(&appsrc, &frame, &mut pts_ns) {
                    warn!("appsrc.push_buffer failed: {e}");
                }
            }
            FeedEvent::Lost => {
                warn!("capture hub stopped; restarting it for this session");
                outbox.send(WsMsg::Info("Screen capture stopped; restarting it".into()));
            }
            FeedEvent::Joined => {
                outbox.send(WsMsg::Info("Screen capture restarted".into()));
            }
            FeedEvent::RetryFailed(e, delay) => {
                warn!("capture restart failed: {e}");
                outbox.send(WsMsg::Error(format!(
                    "Screen capture failed: {e}; retrying in {delay:?}"
                )));
            }
        }
    }
    info!("raw->appsrc push task ended");
}

pub(super) async fn stop_stream_runtime(mut rt: StreamRuntime) {
    rt.stop.cancel();
    stop_pipelines(vec![rt.stream.pipeline.clone()], 1500, None).await;
    for task in std::mem::take(&mut rt.tasks) {
        let _ = task.await;
    }
    info!("stream runtime fully stopped");
}

/// Stops a runtime in the background, so the session keeps reading and
/// writing its WebSocket while the pipelines drain.
pub(super) fn spawn_stop_stream_runtime(rt: StreamRuntime) {
    drop(tokio::spawn(stop_stream_runtime(rt)));
}
