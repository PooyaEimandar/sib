//! Each viewer's H264 encoder pipeline and the controls it takes.

use super::config::StreamCtrl;
use super::gst_util::{
    configure_raw_source, gst_has_element, launch_pipeline, set_prop_from_str, set_prop_int,
};
use glib::prelude::ObjectExt;
use gst::prelude::*;
use gstreamer as gst;
use gstreamer_app as gst_app;
use gstreamer_video as gst_video;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::sync::mpsc;
use tracing::warn;

// GStreamer stream pieces
pub(super) struct GstStream {
    pub(super) pipeline: gst::Pipeline,
    // video-only controls
    pub(super) capsfilter: Option<gst::Element>,
    pub(super) encoder: Option<gst::Element>,
    pub(super) frame_counter: Arc<AtomicU64>,
    pub(super) dropped_counter: Arc<AtomicU64>,
}

// Per-user H264 encoder pipeline (appsrc -> encode -> appsink)
pub(super) fn build_encoder_pipeline_h264_from_appsrc(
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

pub(super) fn request_keyframe(pipeline: &gst::Pipeline) {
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

pub(super) fn apply_ctrl(stream: &GstStream, ctrl: &StreamCtrl) -> std::io::Result<()> {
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
    set_encoder_bitrate(encoder, ctrl.bitrate_kbps);
    Ok(())
}

/// Changes only the encoder's bitrate, leaving its output caps alone.
pub(super) fn apply_bitrate(stream: &GstStream, kbps: i32) {
    if let Some(encoder) = stream.encoder.as_ref() {
        set_encoder_bitrate(encoder, kbps);
    }
}

fn set_encoder_bitrate(encoder: &gst::Element, kbps: i32) {
    // bitrate knobs vary per encoder
    let kbps = kbps.clamp(StreamCtrl::KBPS_RANGE.0, StreamCtrl::KBPS_RANGE.1) as u64;
    set_prop_int(encoder, "bitrate", kbps);
    set_prop_int(encoder, "max-bitrate", kbps);
    set_prop_int(encoder, "target-bitrate", kbps);
}
