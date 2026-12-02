//! The RTMP broadcast: its pipeline, its feeds from the shared hubs, and the
//! thread that runs it for a server's lifetime.

use super::audio::{
    AUDIO_HUBS, RAW_AUDIO_BYTES_PER_SEC, RAW_AUDIO_CAPS, audio_enabled, raw_audio_duration,
    raw_audio_subscriber,
};
use super::capture::{CAPTURE_HUBS, CapturedFrame, capture_subscriber, push_captured_frame};
use super::config::{AudioSource, RtmpBroadcaster};
use super::gst_util::{
    NullOnDrop, configure_live_source, gst_has_element, launch_pipeline, log_bus_message,
    start_pipeline_blocking, stop_pipelines,
};
use super::hub::{Feed, FeedEvent};
use bytes::Bytes;
use gst::prelude::*;
use gstreamer as gst;
use gstreamer_app as gst_app;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn};

/// The task of the most recent RTMP broadcast. A new broadcast waits for it
/// to end, so two broadcasts never push the same stream key at once.
fn rtmp_task_slot() -> &'static std::sync::Mutex<Option<RtmpTask>> {
    static SLOT: std::sync::Mutex<Option<RtmpTask>> = std::sync::Mutex::new(None);
    &SLOT
}

/// One RTMP broadcast's task. A task stopped while it still waited for its
/// predecessor never broadcast, and ends with that predecessor's
/// (unfinished) task, for its successor to wait on instead.
pub(super) struct RtmpTask(pub(super) tokio::task::JoinHandle<Option<RtmpTask>>);

/// Waits until no earlier broadcast runs: for `previous`, and for any
/// predecessor it hands on. If `stop` fires first, returns the task still
/// being waited for.
pub(super) async fn await_previous_rtmp(
    mut previous: Option<RtmpTask>,
    stop: &CancellationToken,
) -> Result<(), RtmpTask> {
    while let Some(mut task) = previous.take() {
        let ended = tokio::select! {
            _ = stop.cancelled() => None,
            ended = &mut task.0 => Some(ended),
        };
        match ended {
            None => return Err(task),
            // A failed (panicked or aborted) task hands nothing on.
            Some(ended) => previous = ended.ok().flatten(),
        }
    }
    Ok(())
}

/// Delay before rebuilding a failed RTMP pipeline; it doubles up to the
/// maximum, and resets after a broadcast that lasted longer than the maximum.
const RTMP_RETRY_MIN: Duration = Duration::from_secs(2);
const RTMP_RETRY_MAX: Duration = Duration::from_secs(60);

/// Time an RTMP broadcast is given to send EOS to the ingest server.
const RTMP_DRAIN_MS: u64 = 1500;

/// Audio silence the RTMP broadcast sends when it has no audio: one chunk
/// per tick, once real audio has been missing this long.
const RTMP_SILENCE_CHUNK: Duration = Duration::from_millis(20);
const RTMP_SILENCE_AFTER: Duration = Duration::from_millis(200);

/// 20 ms ([`RTMP_SILENCE_CHUNK`]) of silence in [`RAW_AUDIO_CAPS`].
static RTMP_SILENCE: [u8; RAW_AUDIO_BYTES_PER_SEC / 50] = [0; RAW_AUDIO_BYTES_PER_SEC / 50];

/// The RTMP broadcast's pipeline and its two inputs.
pub(super) struct RtmpPipeline {
    pub(super) pipeline: gst::Pipeline,
    /// Raw capture frames (`appsrc name=rawsrc`).
    pub(super) video: gst_app::AppSrc,
    /// Raw audio in [`RAW_AUDIO_CAPS`] (`appsrc name=audiosrc`); `None` when
    /// this host has no AAC encoder, and the broadcast carries no audio.
    pub(super) audio: Option<gst_app::AppSrc>,
}

/// The RTMP broadcast: raw capture frames encoded to H264, muxed with AAC
/// audio into FLV and pushed to the ingest server.
///
/// It is its own pipeline, fed from the shared hubs like a viewer's encoder,
/// so an RTMP failure cannot stop the shared capture, and it never opens a
/// device itself. `Ok(None)` means RTMP cannot run on this host, which
/// retrying does not change.
pub(super) fn build_rtmp_pipeline(
    r: &RtmpBroadcaster,
    fps: i32,
) -> std::io::Result<Option<RtmpPipeline>> {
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

    // Audio comes from the shared audio hub, or is silence the feeder makes
    // when there is none (some players choke on no audio track).
    let audio_branch = if let (Some(aac_enc), true) = (aac_enc, has_aacparse) {
        format!(
            r#"
            appsrc name=audiosrc is-live=true format=time do-timestamp=true block=false max-bytes=0 caps={RAW_AUDIO_CAPS} !
                queue leaky=downstream max-size-buffers=8 max-size-bytes=0 max-size-time=0 !
                audioconvert !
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
    let appsrc = |name: &str| -> std::io::Result<Option<gst_app::AppSrc>> {
        pipeline
            .by_name(name)
            .map(|e| {
                e.downcast::<gst_app::AppSrc>()
                    .map_err(|_| std::io::Error::other(format!("RTMP {name} is not an AppSrc")))
            })
            .transpose()
    };
    let video =
        appsrc("rawsrc")?.ok_or_else(|| std::io::Error::other("RTMP appsrc rawsrc not found"))?;
    configure_live_source(&video, 2)?;
    let audio = appsrc("audiosrc")?;
    if let Some(audio) = audio.as_ref() {
        // About 160 ms of 10 ms buffers; older audio is dropped first.
        configure_live_source(audio, 16)?;
    }
    Ok(Some(RtmpPipeline {
        pipeline,
        video,
        audio,
    }))
}

/// What a broadcast feeds its pipeline from. The feeds outlive pipeline
/// rebuilds, and their subscriptions keep the hubs running meanwhile.
struct RtmpFeeds {
    video: Feed<CapturedFrame>,
    /// Raw audio from the shared audio hub; `None` when audio is disabled.
    audio: Option<Feed<Bytes>>,
}

impl RtmpFeeds {
    fn skip_stale(&mut self) {
        self.video.skip_stale();
        if let Some(audio) = self.audio.as_mut() {
            audio.skip_stale();
        }
    }
}

/// Runs the RTMP broadcast until `stop` fires, rebuilding the pipeline after
/// a failure.
///
/// It first waits for `previous`, the broadcast before this one, which may
/// still be draining to the same ingest server with the same key. Stopped
/// while waiting, it returns that broadcast's task, which the next broadcast
/// then waits for; otherwise it returns `None`.
///
/// It holds a lease on the capture hub (and the audio hub, when audio is
/// configured) throughout, retries included, so capture runs while RTMP
/// does, with or without viewers.
async fn run_rtmp(
    r: Arc<RtmpBroadcaster>,
    fps: i32,
    audio: AudioSource,
    stop: CancellationToken,
    previous: Option<RtmpTask>,
) -> Option<RtmpTask> {
    if let Err(unfinished) = await_previous_rtmp(previous, &stop).await {
        return Some(unfinished);
    }
    let _capture_lease = CAPTURE_HUBS.lease();
    let audio_on = audio_enabled(&audio);
    let mut audio_lease = audio_on.then(|| AUDIO_HUBS.lease());
    let mut feeds = RtmpFeeds {
        video: Feed::new(capture_subscriber(fps)),
        audio: audio_on.then(|| Feed::new(raw_audio_subscriber(audio))),
    };
    let mut delay = RTMP_RETRY_MIN;
    loop {
        let build_r = r.clone();
        let started = start_pipeline_blocking("RTMP", move || {
            let built = build_rtmp_pipeline(&build_r, fps)?.ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::Unsupported, "RTMP unavailable")
            })?;
            Ok((built.pipeline.clone(), built))
        })
        .await;
        let started_at = Instant::now();
        match started {
            Ok((pipeline, built)) => {
                let running = NullOnDrop::new(&pipeline);
                info!("RTMP broadcast started");
                // Without an AAC encoder the broadcast cannot carry audio, and
                // a rebuild will not find one: let go of the audio hub, so the
                // device closes once no viewer listens.
                if built.audio.is_none() && audio_lease.take().is_some() {
                    warn!("RTMP has no AAC encoder; broadcasting without audio");
                    feeds.audio = None;
                }
                feeds.skip_stale();
                feed_rtmp(&built, &mut feeds, &stop, &r.stream_key).await;
                running.disarm();
                stop_pipelines(vec![pipeline], RTMP_DRAIN_MS, Some(r.stream_key.clone())).await;
            }
            // Missing elements or an unsafe URL: retrying changes nothing.
            Err(e) if e.kind() == std::io::ErrorKind::Unsupported => return None,
            Err(e) => warn!("RTMP start failed: {e}"),
        }

        if stop.is_cancelled() {
            return None;
        }
        if started_at.elapsed() > RTMP_RETRY_MAX {
            delay = RTMP_RETRY_MIN;
        }
        warn!("RTMP broadcast stopped; retrying in {delay:?}");
        tokio::select! {
            _ = stop.cancelled() => return None,
            _ = tokio::time::sleep(delay) => {}
        }
        delay = delay.saturating_mul(2).min(RTMP_RETRY_MAX);
    }
}

/// Pushes captured frames and audio into the RTMP pipeline until it fails or
/// `stop` fires. When the capture hub stops, the broadcast waits for its
/// feed to rejoin a new one; while it has no audio, it sends silence.
async fn feed_rtmp(
    built: &RtmpPipeline,
    feeds: &mut RtmpFeeds,
    stop: &CancellationToken,
    secret: &str,
) {
    let Some(bus) = built.pipeline.bus() else {
        return;
    };
    let RtmpFeeds { video, audio } = feeds;
    // Without an AAC encoder there is nowhere to put audio: leave the audio
    // hub alone.
    let mut audio = audio.as_mut().filter(|_| built.audio.is_some());
    let mut pts_ns = 0;
    let mut last_audio: Option<Instant> = None;
    // An unavailable audio source is reported once, not on every retry.
    let mut audio_failing = false;
    let mut bus_tick = tokio::time::interval(Duration::from_millis(50));
    let mut silence_tick = tokio::time::interval(RTMP_SILENCE_CHUNK);
    silence_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = stop.cancelled() => return,
            _ = bus_tick.tick() => {
                while let Some(msg) = bus.pop() {
                    if log_bus_message("RTMP", &msg, Some(secret)) {
                        return;
                    }
                }
            }
            event = video.next(stop) => match event {
                None => return,
                Some(FeedEvent::Item(frame)) => {
                    if let Err(e) = push_captured_frame(&built.video, &frame, &mut pts_ns) {
                        warn!("RTMP push failed: {e}");
                        return;
                    }
                }
                Some(FeedEvent::Lost) => warn!("RTMP: screen capture stopped; restarting it"),
                Some(FeedEvent::Joined) => info!("RTMP: screen capture joined"),
                Some(FeedEvent::RetryFailed(e, delay)) => {
                    warn!("RTMP: screen capture failed: {e}; retrying in {delay:?}");
                }
            },
            event = next_feed_event(audio.as_deref_mut(), stop) => match event {
                None => return,
                Some(FeedEvent::Item(raw)) => {
                    if let Some(src) = built.audio.as_ref() {
                        last_audio = Some(Instant::now());
                        push_raw_audio(src, raw);
                    }
                }
                Some(FeedEvent::Lost) => warn!("RTMP: audio capture stopped; sending silence"),
                Some(FeedEvent::Joined) => {
                    audio_failing = false;
                    info!("RTMP: audio capture joined");
                }
                Some(FeedEvent::RetryFailed(e, delay)) => {
                    if !audio_failing {
                        warn!("RTMP: audio unavailable ({e}); sending silence, retrying");
                    }
                    audio_failing = true;
                    debug!("RTMP: audio retry failed: {e}; next in {delay:?}");
                }
            },
            _ = silence_tick.tick(), if built.audio.is_some() => {
                if let Some(src) = built.audio.as_ref()
                    && last_audio.is_none_or(|t| t.elapsed() > RTMP_SILENCE_AFTER)
                {
                    push_raw_audio(src, Bytes::from_static(&RTMP_SILENCE));
                }
            }
        }
    }
}

/// [`Feed::next`] of `feed`, or never when there is none.
async fn next_feed_event<T: Clone + Send + 'static>(
    feed: Option<&mut Feed<T>>,
    stop: &CancellationToken,
) -> Option<FeedEvent<T>> {
    match feed {
        Some(feed) => feed.next(stop).await,
        None => std::future::pending().await,
    }
}

/// Pushes raw audio in [`RAW_AUDIO_CAPS`]. The appsrc timestamps it on
/// arrival, so hub audio and silence line up on the pipeline clock.
fn push_raw_audio(appsrc: &gst_app::AppSrc, raw: Bytes) {
    let duration = raw_audio_duration(raw.len());
    let mut buffer = gst::Buffer::from_slice(raw);
    if let Some(writable) = buffer.get_mut() {
        writable.set_duration(gst::ClockTime::from_nseconds(duration.as_nanos() as u64));
    }
    if let Err(e) = appsrc.push_buffer(buffer) {
        debug!("RTMP audio push failed: {e:?}");
    }
}

/// Starts the RTMP broadcast once per [`Server`](super::Server), and stops it when the last
/// clone of that server (the factory, or a connection's service) is dropped,
/// which happens when the server shuts down.
#[derive(Clone, Default)]
pub(super) struct RtmpLifetime(pub(super) Arc<std::sync::Mutex<Option<Background>>>);

impl RtmpLifetime {
    /// Starts the broadcast with `start` unless it runs already. Returns
    /// whether this call started it.
    pub(super) fn start_once(&self, start: impl FnOnce() -> std::io::Result<Background>) -> bool {
        let mut slot = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if slot.is_some() {
            return false;
        }
        match start() {
            Ok(background) => {
                *slot = Some(background);
                true
            }
            Err(e) => {
                warn!("RTMP broadcast could not start: {e}");
                false
            }
        }
    }
}

/// Time a dropped [`Background`] waits for its thread outside an async
/// runtime: the RTMP drain plus some slack.
const BACKGROUND_STOP_WAIT: Duration = Duration::from_millis(RTMP_DRAIN_MS + 1500);

/// A thread that runs until stopped; dropping the handle stops it.
pub(super) struct Background {
    stop: CancellationToken,
    /// Disconnects when the thread's body returns.
    done: std::sync::mpsc::Receiver<()>,
}

impl Background {
    pub(super) fn spawn(
        name: &str,
        body: impl FnOnce(CancellationToken) + Send + 'static,
    ) -> std::io::Result<Self> {
        let stop = CancellationToken::new();
        let (done_tx, done) = std::sync::mpsc::channel::<()>();
        let thread_stop = stop.clone();
        std::thread::Builder::new()
            .name(name.to_owned())
            .spawn(move || {
                // Dropped when the body returns or unwinds.
                let _done = done_tx;
                body(thread_stop);
            })?;
        Ok(Self { stop, done })
    }
}

impl Drop for Background {
    fn drop(&mut self) {
        self.stop.cancel();
        // A server's blocking `start_*` function drops its factory outside
        // any runtime, often right before the process exits: wait, bounded,
        // so the broadcast can end its stream with EOS. Inside a runtime
        // waiting would stall its thread, so the thread finishes alone.
        if tokio::runtime::Handle::try_current().is_err() {
            let _ = self.done.recv_timeout(BACKGROUND_STOP_WAIT);
        }
    }
}

/// The body of the RTMP thread: runs the broadcast on a runtime of its own
/// until `stop` fires and the broadcast has drained. A runtime of its own,
/// because the broadcast (and the hubs it starts) must outlive every
/// connection, and the server's shards may each run their own.
pub(super) fn run_rtmp_thread(
    r: Arc<RtmpBroadcaster>,
    fps: i32,
    audio: AudioSource,
    stop: CancellationToken,
) {
    if let Err(e) = gst::init() {
        error!("RTMP disabled: GStreamer init failed: {e}");
        return;
    }
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            error!("RTMP disabled: no runtime: {e}");
            return;
        }
    };
    let finished = CancellationToken::new();
    {
        let _entered = rt.enter();
        let mut last = rtmp_task_slot()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let previous = last.take();
        let done = finished.clone().drop_guard();
        *last = Some(RtmpTask(tokio::spawn(async move {
            let _done = done;
            run_rtmp(r, fps, audio, stop, previous).await
        })));
    }
    // The task (and so this runtime) must run until the broadcast drained;
    // its successor may still be waiting on it.
    rt.block_on(finished.cancelled());
}
