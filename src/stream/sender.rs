use crate::stream::{
    Codec, Protocol,
    control::{Command, ControlHandle},
    set_pipeline_state,
};
use gstreamer as gst;
use gstreamer::prelude::*;
use std::sync::{Arc, Mutex};
use tracing::{error, info, warn};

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

/// Narrowest and widest accepted frame dimension, in pixels.
const DIM_RANGE: (u32, u32) = (16, 8192);
/// Accepted frame rates.
const FPS_RANGE: (u32, u32) = (1, 240);
/// Accepted bitrates, in kbps.
const KBPS_RANGE: (u32, u32) = (100, 200_000);

/// A requested resolution made usable by the encoders and caps: even
/// dimensions within [`DIM_RANGE`]. `None` for a zero dimension, which no
/// clamping makes meaningful.
fn sanitize_resolution(width: u32, height: u32) -> Option<(u32, u32)> {
    if width == 0 || height == 0 {
        return None;
    }
    let dim = |v: u32| v.clamp(DIM_RANGE.0, DIM_RANGE.1) & !1;
    Some((dim(width), dim(height)))
}

/// A requested frame rate within [`FPS_RANGE`]; `None` for zero.
fn sanitize_fps(fps: u32) -> Option<u32> {
    (fps != 0).then(|| fps.min(FPS_RANGE.1))
}

fn sanitize_bitrate(kbps: u32) -> u32 {
    kbps.clamp(KBPS_RANGE.0, KBPS_RANGE.1)
}

impl Config {
    /// These settings limited to what the pipeline accepts. Zero
    /// dimensions or frame rate fall back to 640x480 and 30 fps.
    fn sanitized(&self) -> Self {
        let (width, height) = sanitize_resolution(self.width, self.height).unwrap_or((640, 480));
        Self {
            width,
            height,
            fps: sanitize_fps(self.fps).unwrap_or(30),
            bitrate: sanitize_bitrate(self.bitrate),
            ..self.clone()
        }
    }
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

        // AV1 bitrate changes waiting for a rebuild, which they get at most
        // once per AV1_REBUILD_MIN_INTERVAL.
        let mut av1_rebuilds = RebuildLimiter::default();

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
                            pending_bitrate = Some(sanitize_bitrate(br));
                        }
                        // Invalid values are dropped here: a pipeline rebuilt
                        // with them fails, and that would end `run`.
                        Command::SetFps(fps) => match sanitize_fps(fps) {
                            Some(fps) => {
                                pending_fps = Some(fps);
                                needs_restart = true;
                            }
                            None => warn!("ignoring SetFps({fps})"),
                        },
                        Command::SetResolution(w, h) => match sanitize_resolution(w, h) {
                            Some(resolution) => {
                                pending_resolution = Some(resolution);
                                needs_restart = true;
                            }
                            None => warn!("ignoring SetResolution({w}, {h})"),
                        },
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
            // Restored if the pipeline does not start with the new settings.
            let previous = cfg.clone();

            if let Some(br) = pending_bitrate {
                cfg.bitrate = br;
                if cfg.codec == Codec::AV1 {
                    // The AV1 encoder runs at a CRF derived from the bitrate
                    // when the pipeline is built, so a new bitrate rebuilds
                    // it; a burst of changes costs one rebuild, with the
                    // latest bitrate.
                    av1_rebuilds.request();
                    info!("GStreamer AV1 bitrate changed to {br} kbps; rebuild pending");
                } else if !needs_restart && let Some(enc) = pipeline.by_name("encoder") {
                    let br = clamp_to_pspec(&enc, "bitrate", br);
                    cfg.bitrate = br;
                    enc.set_property("bitrate", br);
                    info!("GStreamer x264 bitrate updated to {br} kbps");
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

            let now = std::time::Instant::now();
            needs_restart |= av1_rebuilds.due(now);
            if needs_restart {
                // Any rebuild reads the current settings, pending AV1
                // bitrate included.
                av1_rebuilds.rebuilt(now);
                info!("Restarting GStreamer pipeline...");
                set_pipeline_state(&pipeline, gst::State::Null)?;
                (pipeline, bus) = match start_pipeline(&mut build) {
                    Ok(started) => started,
                    Err(e) => {
                        error!(
                            "restart with the new settings failed ({e}); restoring the previous ones"
                        );
                        *self.config.lock().map_err(|e| {
                            std::io::Error::other(format!("could not lock gstreamer config: {e}"))
                        })? = previous;
                        start_pipeline(&mut build)?
                    }
                };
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
            .map_err(|e| std::io::Error::other(format!("could not lock gstreamer config: {e}")))?
            .sanitized();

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

/// Least time between two rebuilds for AV1 bitrate changes.
const AV1_REBUILD_MIN_INTERVAL: std::time::Duration = std::time::Duration::from_secs(1);

/// Rate-limits the pipeline rebuilds AV1 bitrate changes cause: a change
/// rebuilds at once if the last rebuild is at least
/// [`AV1_REBUILD_MIN_INTERVAL`] old, otherwise once that much time has
/// passed, with the latest bitrate.
#[derive(Debug, Default)]
struct RebuildLimiter {
    pending: bool,
    last: Option<std::time::Instant>,
}

impl RebuildLimiter {
    fn request(&mut self) {
        self.pending = true;
    }

    /// Whether a requested rebuild may run at `now`.
    fn due(&self, now: std::time::Instant) -> bool {
        self.pending
            && self
                .last
                .is_none_or(|last| now.saturating_duration_since(last) >= AV1_REBUILD_MIN_INTERVAL)
    }

    /// Records a rebuild at `now`, which applied every pending change.
    fn rebuilt(&mut self, now: std::time::Instant) {
        self.pending = false;
        self.last = Some(now);
    }
}

/// Builds a replacement pipeline and sets it PLAYING. On failure the
/// pipeline is set NULL again.
fn start_pipeline(
    build: &mut impl FnMut() -> std::io::Result<gst::Pipeline>,
) -> std::io::Result<(gst::Pipeline, gst::Bus)> {
    let pipeline = build()?;
    let bus = pipeline
        .bus()
        .ok_or_else(|| std::io::Error::other("replacement pipeline has no bus"))?;
    if let Err(e) = set_pipeline_state(&pipeline, gst::State::Playing) {
        let _ = pipeline.set_state(gst::State::Null);
        return Err(e);
    }
    Ok((pipeline, bus))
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
