use crate::stream::{
    Codec, Protocol,
    control::{Command, ControlHandle},
    set_pipeline_state,
};
use gstreamer as gst;
use gstreamer::prelude::*;
use std::sync::{Arc, Mutex};
use tracing::{error, info};

#[derive(Clone)]
pub struct Config {
    pub host: String,
    pub port: u16,
    pub width: u32,
    pub height: u32,
    pub bitrate: u32,
    pub fps: u32,
    pub ping: u32,
    pub protocol: Protocol,
    pub codec: Codec,
}

pub struct Sender {
    config: Arc<Mutex<Config>>,
    control: ControlHandle,
}

impl Sender {
    pub fn new(config: Config, control: ControlHandle) -> std::io::Result<Self> {
        gst::init()
            .map_err(|e| std::io::Error::other(format!("failed to init gstreamer because: {e}")))?;
        Ok(Self {
            config: Arc::new(Mutex::new(config)),
            control,
        })
    }

    fn build_sink(cfg: &Config) -> std::io::Result<String> {
        let host = crate::stream::validated_host(&cfg.host).ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "sender host must be an IP address or a DNS name",
            )
        })?;
        Ok(match cfg.protocol {
            Protocol::UDP => {
                let payloader = if cfg.codec == Codec::H264 {
                    "rtph264pay config-interval=1 pt=96"
                } else {
                    "rtpav1pay pt=96"
                };
                format!(
                    " {payloader} ! udpsink host={} port={} sync=false",
                    host.trim_start_matches('[').trim_end_matches(']'),
                    cfg.port
                )
            }
            Protocol::SRT => {
                let payloader = if cfg.codec == Codec::H264 {
                    "h264parse ! mpegtsmux"
                } else {
                    "av1parse ! matroskamux"
                };
                let latency = ((cfg.ping as f64 * 3.5).round() as u64).clamp(50, 8000);
                format!(
                    " {payloader} ! srtsink uri=\"srt://{}:{}?mode=listener&latency={}\"",
                    host, cfg.port, latency
                )
            }
        })
    }

    pub fn run(&mut self) -> std::io::Result<()> {
        self.run_with_builder(|| self.build_pipeline())
    }

    fn run_with_builder(
        &self,
        mut build: impl FnMut() -> std::io::Result<gst::Pipeline>,
    ) -> std::io::Result<()> {
        let mut pipeline = build()?;
        let mut bus = match pipeline.bus() {
            Some(bus) => bus,
            None => {
                return Err(std::io::Error::other(
                    "failed to get bus from gstreamer pipeline",
                ));
            }
        };

        set_pipeline_state(&pipeline, gst::State::Playing)?;
        info!("GStreamer pipeline started");

        loop {
            if let Some(msg) = bus.timed_pop(gst::ClockTime::from_mseconds(10)) {
                match msg.view() {
                    gst::MessageView::Eos(..) => break,
                    gst::MessageView::Error(err) => {
                        let error = crate::stream::gst_error_to_io(err);
                        error!("{error}");
                        let _ = pipeline.set_state(gst::State::Null);
                        return Err(error);
                    }
                    _ => {}
                }
            }

            let mut needs_restart = false;
            let mut pending_bitrate: Option<u32> = None;
            let mut pending_fps: Option<u32> = None;
            let mut pending_resolution: Option<(u32, u32)> = None;

            // Collect all control commands in a batch
            while let Some(batch) = self.control.try_recv() {
                for cmd in batch {
                    match cmd {
                        Command::SetBitrate(br) => {
                            pending_bitrate = Some(br);
                        }
                        Command::SetFps(fps) => {
                            pending_fps = Some(fps);
                            needs_restart = true;
                        }
                        Command::SetResolution(w, h) => {
                            pending_resolution = Some((w, h));
                            needs_restart = true;
                        }
                        Command::Stop => {
                            info!("Received stop command, shutting down GStreamer");
                            return pipeline
                                .set_state(gst::State::Null)
                                .map(|_| ())
                                .map_err(|e| {
                                    std::io::Error::other(format!(
                                        "Failed to set NULL state to GStreamer pipeline: {e}"
                                    ))
                                });
                        }
                    }
                }
            }

            // Apply updates
            let mut cfg = self.config.lock().map_err(|e| {
                std::io::Error::other(format!("could not lock gstreamer config: {e}"))
            })?;

            if let Some(br) = pending_bitrate {
                cfg.bitrate = br;
                if !needs_restart && let Some(enc) = pipeline.by_name("encoder") {
                    if cfg.codec == Codec::H264 {
                        let br = clamp_to_pspec(&enc, "bitrate", br);
                        cfg.bitrate = br;
                        enc.set_property("bitrate", br);
                        info!("GStreamer x264 bitrate updated to {br} kbps");
                    } else {
                        info!("GStreamer AV1 CRF update based on bitrate");
                    }
                }
            }

            if let Some(fps) = pending_fps {
                cfg.fps = fps;
                info!("GStreamer FPS changed to {fps}");
            }

            if let Some((w, h)) = pending_resolution {
                cfg.width = w;
                cfg.height = h;
                info!("GStreamer resolution changed to {w}x{h}");
            }

            drop(cfg);

            if needs_restart {
                info!("Restarting GStreamer pipeline...");
                set_pipeline_state(&pipeline, gst::State::Null)?;
                pipeline = build()?;
                bus = pipeline
                    .bus()
                    .ok_or_else(|| std::io::Error::other("replacement pipeline has no bus"))?;
                set_pipeline_state(&pipeline, gst::State::Playing)?;
                info!("GStreamer pipeline restarted");
            }
        }

        info!("GStreamer is shutting down");
        set_pipeline_state(&pipeline, gst::State::Null)
    }

    fn build_pipeline(&self) -> std::io::Result<gst::Pipeline> {
        let cfg = self
            .config
            .lock()
            .map_err(|e| std::io::Error::other(format!("could not lock gstreamer config: {e}")))?;

        let sink = Self::build_sink(&cfg)?;

        let video_src = if cfg!(target_os = "macos") {
            "avfvideosrc capture-screen=true"
        } else if cfg!(target_os = "windows") {
            "d3d11screencapturesrc"
        } else {
            return Err(std::io::Error::other(
                "unsupported platform for screen capture (need macOS or Windows)",
            ));
        };

        let pipeline_str = if cfg.codec == Codec::AV1 {
            let crf = match (u64::from(cfg.width) * u64::from(cfg.height), cfg.bitrate) {
                // ≤360p (e.g., 640×360 or less)
                (res, b) if res <= 640u64 * 360 => match b {
                    0..=500 => 40,
                    501..=800 => 35,
                    801..=1500 => 30,
                    _ => 28,
                },
                // 480p–720p range
                (res, b) if res <= 1280u64 * 720 => match b {
                    0..=500 => 38,
                    501..=800 => 33,
                    801..=1500 => 28,
                    1501..=2500 => 26,
                    _ => 24,
                },
                // ≥1080p
                (_, b) => match b {
                    0..=1000 => 36,
                    1001..=2000 => 30,
                    2001..=4000 => 26,
                    _ => 24,
                },
            };
            // videotestsrc is-live=true
            format!(
                "{video_src} !video/x-raw,framerate={f}/1 ! videoscale ! video/x-raw,width={w},height={h} ! videoconvert ! \
                svtav1enc name=encoder crf={crf} preset=12 target-socket=-1 intra-period-length=15 ! \
                av1parse ! {sink}",
                f = cfg.fps,
                w = cfg.width,
                h = cfg.height,
                sink = sink,
            )
        } else {
            // videotestsrc is-live=true
            format!(
                "{video_src} ! video/x-raw,framerate={f}/1 ! videoscale ! video/x-raw,width={w},height={h} ! videoconvert ! \
                x264enc name=encoder tune=zerolatency bitrate={b} speed-preset=ultrafast ! {sink}",
                f = cfg.fps,
                w = cfg.width,
                h = cfg.height,
                b = cfg.bitrate,
                sink = sink,
            )
        };

        info!("GStreamer is building: {pipeline_str}");
        gst::parse::launch(&pipeline_str)
            .map_err(|e| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("Parse error: {e}"),
                )
            })?
            .downcast::<gst::Pipeline>()
            .map_err(|e| std::io::Error::other(format!("Not a pipeline: {e:?}")))
    }
}

/// Clamps `value` into the range the element's `u32`/`i32` property allows, so
/// `set_property` cannot panic on an out-of-range value.
fn clamp_to_pspec(element: &gst::Element, name: &str, value: u32) -> u32 {
    let Some(pspec) = element.find_property(name) else {
        return value;
    };
    let (min, max) = if let Some(p) = pspec.downcast_ref::<gstreamer::glib::ParamSpecUInt>() {
        (u64::from(p.minimum()), u64::from(p.maximum()))
    } else if let Some(p) = pspec.downcast_ref::<gstreamer::glib::ParamSpecInt>() {
        (
            u64::try_from(p.minimum()).unwrap_or(0),
            u64::try_from(p.maximum()).unwrap_or(0),
        )
    } else {
        return value;
    };
    let v = u64::from(value);
    let v = if v > max { max } else { v };
    let v = if v < min { min } else { v };
    u32::try_from(v).unwrap_or(value)
}

#[cfg(test)]
#[path = "../../tests/unit/stream/sender_tests.rs"]
mod tests;
