//! The shared screen capture: one pipeline of raw NV12 frames, fanned out
//! to every viewer's encoder and to the RTMP broadcast.

use super::gst_util::{NullOnDrop, gst_has_element, launch_pipeline, start_pipeline_blocking};
use super::hub::{
    Hub, HubCore, HubRegistry, SubscribeFn, Subscription, next_hub_id, spawn_hub_watcher,
};
use bytes::Bytes;
use gst::prelude::*;
use gstreamer as gst;
use gstreamer_app as gst_app;
use std::sync::Arc;
use tokio::sync::broadcast;
use tokio_util::sync::CancellationToken;

/// One frame of the shared capture; its bytes are shared, not copied, by
/// every subscriber.
#[derive(Clone)]
pub(super) struct CapturedFrame {
    pub(super) data: Bytes,              // raw NV12 bytes
    pub(super) caps: gst::Caps,          // actual capture dimensions and frame rate
    pub(super) dur: std::time::Duration, // frame duration
}

pub(super) struct CaptureHub {
    pub(super) core: HubCore,
    pub(super) tx: broadcast::Sender<CapturedFrame>,
}

impl Hub for CaptureHub {
    const WHAT: &'static str = "capture";
    fn core(&self) -> &HubCore {
        &self.core
    }
}

pub(super) static CAPTURE_HUBS: HubRegistry<CaptureHub> = HubRegistry::new();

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

/// The shared screen capture's hub, started if there is none. Capture runs
/// at the frame rate of whoever starts it (each server's configured rate);
/// each viewer's encoder drops frames down to its own rate.
///
/// The caller must hold a lease on [`CAPTURE_HUBS`], or the hub may be
/// stopped as soon as it starts.
async fn ensure_capture_hub(fps: i32) -> std::io::Result<Arc<CaptureHub>> {
    CAPTURE_HUBS.ensure(|| start_capture_hub(fps)).await
}

/// Subscribes to the shared capture, starting it if needed. The caller holds
/// a lease on [`CAPTURE_HUBS`].
pub(super) async fn subscribe_capture(fps: i32) -> std::io::Result<Subscription<CapturedFrame>> {
    let hub = ensure_capture_hub(fps).await?;
    Ok((hub.tx.subscribe(), hub.core.stop.clone()))
}

pub(super) fn capture_subscriber(fps: i32) -> SubscribeFn<CapturedFrame> {
    Arc::new(move || Box::pin(subscribe_capture(fps)))
}

async fn start_capture_hub(fps: i32) -> std::io::Result<CaptureHub> {
    let (tx, _rx) = broadcast::channel::<CapturedFrame>(16);
    let callback_tx = tx.clone();
    let (pipeline, ()) = start_pipeline_blocking("capture", move || {
        let (pipeline, appsink) = build_capture_pipeline(fps)?;
        let tx = callback_tx;
        // appsink callback -> broadcast frames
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
        Ok((pipeline, ()))
    })
    .await?;
    let started = NullOnDrop::new(&pipeline);

    let id = next_hub_id();
    let stop = CancellationToken::new();
    let bus_handle = spawn_hub_watcher(&CAPTURE_HUBS, id, &pipeline, &stop)?;

    started.disarm();
    Ok(CaptureHub {
        core: HubCore {
            id,
            pipeline,
            stop,
            bus_handle,
        },
        tx,
    })
}

/// Pushes one captured frame into an encoder's appsrc, stamped `pts_ns`,
/// and advances `pts_ns` past it.
pub(super) fn push_captured_frame(
    appsrc: &gst_app::AppSrc,
    frame: &CapturedFrame,
    pts_ns: &mut u64,
) -> std::io::Result<()> {
    if appsrc.caps().as_ref() != Some(&frame.caps) {
        appsrc.set_caps(Some(&frame.caps));
    }
    let dur_ns = (frame.dur.as_nanos() as u64).max(1);
    // Shares the frame's bytes (refcounted) with every other viewer's
    // encoder instead of copying a whole raw frame per viewer.
    let mut buffer = gst::Buffer::from_slice(frame.data.clone());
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
