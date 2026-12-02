use crate::stream::{Codec, Protocol};
use gstreamer as gst;
use gstreamer::prelude::*;
use gstreamer_app::{AppSink, AppSinkCallbacks};
use gstreamer_video::{VideoFrameRef, VideoInfo, prelude::VideoFrameExt};
use std::sync::{Arc, Mutex};
use tracing::{error, info, warn};

/// Pixel format of the frames [`Receiver::run`] hands to its callback.
pub const FRAME_FORMAT: &str = "RGBA";
/// Bytes per pixel of [`FRAME_FORMAT`].
pub const BYTES_PER_PIXEL: usize = 4;

#[derive(Clone)]
pub struct Config {
    /// SRT: the sender to call (an IP address or a DNS name).
    ///
    /// UDP: a multicast group (IPv4 or IPv6) to join and receive on, or
    /// `::` to receive on every IPv6 interface. Any other value, including
    /// an empty one or the sender's address, receives on every IPv4
    /// interface.
    pub host: String,
    pub port: u16,
    pub codec: Codec,
    pub protocol: Protocol,
    /// SRT latency, and the RTP jitter buffer's latency for UDP. For UDP,
    /// `0` keeps the jitter buffer's default (200 ms).
    pub latency_ms: u32,
}

pub struct Receiver {
    pub config: Config,
}

impl Receiver {
    pub fn new(config: Config) -> std::io::Result<Self> {
        gst::init().map_err(|e| std::io::Error::other(format!("failed to init gstreamer: {e}")))?;
        Ok(Self { config })
    }

    /// The `gst-launch` description of the receiving pipeline: source,
    /// depayload/demux, decode, and conversion to [`FRAME_FORMAT`].
    fn pipeline_description(config: &Config) -> std::io::Result<String> {
        let srcsink = match config.protocol {
            Protocol::UDP => {
                let (encoding, decode) = match config.codec {
                    Codec::H264 => ("H264", "rtph264depay ! avdec_h264"),
                    Codec::AV1 => ("AV1", "rtpav1depay ! av1parse ! dav1ddec"),
                };
                let address = udp_listen_address(&config.host)
                    .map(|ip| format!("address={ip} auto-multicast=true "))
                    .unwrap_or_default();
                // 0 keeps the element's default latency (200 ms).
                let latency = if config.latency_ms == 0 {
                    String::new()
                } else {
                    format!(" latency={}", config.latency_ms)
                };
                format!(
                    "udpsrc {address}port={} caps=\"application/x-rtp, media=video, \
                     encoding-name={encoding}, payload=96, clock-rate=90000\" ! \
                     rtpjitterbuffer{latency} ! {decode}",
                    config.port,
                )
            }
            Protocol::SRT => {
                let host = crate::stream::validated_host(&config.host).ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "receiver host must be an IP address or a DNS name",
                    )
                })?;
                let decode = match config.codec {
                    Codec::H264 => "tsdemux ! h264parse ! avdec_h264",
                    Codec::AV1 => "matroskademux ! av1parse ! dav1ddec",
                };
                format!(
                    "srtsrc uri=\"srt://{}:{}?mode=caller&latency={}\" ! {}",
                    host, config.port, config.latency_ms, decode
                )
            }
        };
        // Decoders choose their own output format and row padding; convert to
        // one fixed format so the callback knows what it gets.
        Ok(format!(
            "{srcsink} ! videoconvert ! video/x-raw,format={FRAME_FORMAT} ! \
             appsink name=appsink sync=false"
        ))
    }

    fn build_pipeline(&self) -> std::io::Result<gst::Pipeline> {
        let pipeline_str = Self::pipeline_description(&self.config)?;
        let pipeline = gst::parse::launch(&pipeline_str)
            .map_err(|e| std::io::Error::other(format!("Pipeline parse error: {e}")))?
            .downcast::<gst::Pipeline>()
            .map_err(|e| std::io::Error::other(format!("Not a pipeline: {e:?}")))?;

        Ok(pipeline)
    }

    /// Receives and decodes until `stop_flag` is set or the stream ends.
    ///
    /// The callback gets each frame as `(data, width, height)`: tightly
    /// packed [`FRAME_FORMAT`] (RGBA) pixels, `width * BYTES_PER_PIXEL`
    /// bytes per row with no padding, `height` rows. (Earlier versions
    /// passed the decoder's own output, usually planar I420, unconverted.)
    pub fn run<F>(&self, stop_flag: Arc<Mutex<bool>>, callback: F) -> std::io::Result<()>
    where
        F: FnMut(&[u8], usize, usize) + Send + 'static,
    {
        let pipeline = self.build_pipeline()?;
        let element = pipeline
            .by_name("appsink")
            .ok_or_else(|| std::io::Error::other("appsink element not found"))?;
        let appsink = element
            .downcast::<AppSink>()
            .map_err(|_| std::io::Error::other("appsink downcast failed"))?;

        let callback_ref = Arc::new(Mutex::new(Some(callback)));

        let cb = callback_ref.clone();
        // Reused for frames whose rows are padded.
        let mut scratch = Vec::new();
        appsink.set_callbacks(
            AppSinkCallbacks::builder()
                .new_sample(move |sink| {
                    let sample = sink.pull_sample().map_err(|_| gst::FlowError::Eos)?;
                    let buffer = sample.buffer().ok_or(gst::FlowError::Error)?;
                    let caps = sample.caps().ok_or(gst::FlowError::Error)?;
                    let info = VideoInfo::from_caps(caps).map_err(|_| gst::FlowError::Error)?;
                    // Honors a video meta's strides, unlike the caps alone.
                    let frame = VideoFrameRef::from_buffer_ref_readable(buffer, &info)
                        .map_err(|_| gst::FlowError::Error)?;

                    let width = frame.width() as usize;
                    let height = frame.height() as usize;
                    let stride = frame
                        .plane_stride()
                        .first()
                        .and_then(|s| usize::try_from(*s).ok())
                        .ok_or(gst::FlowError::Error)?;
                    let plane = frame.plane_data(0).map_err(|_| gst::FlowError::Error)?;
                    let row_bytes = width * BYTES_PER_PIXEL;
                    let Some(data) = packed_rows(plane, stride, row_bytes, height, &mut scratch)
                    else {
                        warn!("receiver: frame smaller than its {width}x{height} caps; dropped");
                        return Ok(gst::FlowSuccess::Ok);
                    };

                    let mut cb_guard = cb.lock().map_err(|_| gst::FlowError::Error)?;
                    if let Some(ref mut cb_fn) = *cb_guard {
                        cb_fn(data, width, height);
                    }

                    Ok(gst::FlowSuccess::Ok)
                })
                .build(),
        );

        pipeline
            .set_state(gst::State::Playing)
            .map_err(|e| std::io::Error::other(format!("Failed to start pipeline: {e}")))?;

        let bus = match pipeline.bus() {
            Some(bus) => bus,
            None => {
                let _ = pipeline.set_state(gst::State::Null);
                return Err(std::io::Error::other(
                    "failed to get bus from gstreamer pipeline",
                ));
            }
        };
        let result = wait_for_shutdown(&bus, &stop_flag);
        let shutdown = pipeline
            .set_state(gst::State::Null)
            .map(|_| ())
            .map_err(|e| std::io::Error::other(format!("Shutdown failed: {e}")));
        result.and(shutdown)
    }
}

/// The address a UDP receiver binds for `host`: the group, for a multicast
/// address (which `udpsrc` then joins), or `::` for the unspecified IPv6
/// address. `None` otherwise: the default, every IPv4 interface. A unicast
/// `host` (often the sender's address) is not bound, as that would drop
/// datagrams sent to the machine's other addresses.
fn udp_listen_address(host: &str) -> Option<std::net::IpAddr> {
    let host = host.trim();
    let bare = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    let ip = bare.parse::<std::net::IpAddr>().ok()?;
    (ip.is_multicast() || (ip.is_ipv6() && ip.is_unspecified())).then_some(ip)
}

/// The `height` rows of `row_bytes` each from `plane`, whose rows are
/// `stride` bytes apart: `plane` itself when rows are not padded, otherwise
/// a copy in `scratch`. `None` if `plane` is too short.
fn packed_rows<'a>(
    plane: &'a [u8],
    stride: usize,
    row_bytes: usize,
    height: usize,
    scratch: &'a mut Vec<u8>,
) -> Option<&'a [u8]> {
    let total = row_bytes.checked_mul(height)?;
    if stride == row_bytes {
        return plane.get(..total);
    }
    if stride < row_bytes {
        return None;
    }
    scratch.clear();
    scratch.reserve(total);
    for row in 0..height {
        let start = row.checked_mul(stride)?;
        scratch.extend_from_slice(plane.get(start..start.checked_add(row_bytes)?)?);
    }
    Some(scratch.as_slice())
}

fn wait_for_shutdown(bus: &gst::Bus, stop_flag: &Mutex<bool>) -> std::io::Result<()> {
    loop {
        use gst::MessageView;
        if *stop_flag
            .lock()
            .map_err(|e| std::io::Error::other(format!("stop flag lock poisoned: {e}")))?
        {
            warn!("Graceful shutdown triggered.");
            return Ok(());
        }
        // A flag update does not post a GStreamer message. Bound the wait so a
        // quiet or stalled pipeline can still shut down promptly.
        if let Some(msg) = bus.timed_pop(gst::ClockTime::from_mseconds(50)) {
            match msg.view() {
                MessageView::Error(err) => {
                    let error = crate::stream::gst_error_to_io(err);
                    error!("{error}");
                    return Err(error);
                }
                MessageView::Eos(..) => {
                    info!("EOS received");
                    break;
                }
                _ => {}
            }
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "../../tests/unit/stream/receiver_tests.rs"]
mod tests;
