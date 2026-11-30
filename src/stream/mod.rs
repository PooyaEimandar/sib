#[derive(Clone, PartialEq)]
pub enum Codec {
    H264,
    AV1,
}

#[derive(Clone)]
pub enum Protocol {
    UDP,
    SRT,
}

#[cfg(any(
    feature = "stm-udp-receiver",
    feature = "stm-udp-sender",
    feature = "stm-webrtc-sender"
))]
pub(crate) fn is_gst_launch_safe(s: &str) -> bool {
    !s.is_empty()
        && !s
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '"' | '\\' | '!'))
}

/// Validates a network host (IP literal or DNS name) for use inside a
/// `gst-launch` description and returns it in URL form: IPv6 literals are
/// wrapped in brackets. Anything that could alter a URL or the pipeline
/// description (`?`, `&`, `#`, `@`, `/`, `:` outside IPv6, quotes, ...) is
/// rejected.
#[cfg(any(feature = "stm-udp-receiver", feature = "stm-udp-sender"))]
pub(crate) fn validated_host(host: &str) -> Option<String> {
    use std::net::IpAddr;
    let bare = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(ip) = bare.parse::<IpAddr>() {
        return Some(match ip {
            IpAddr::V4(v4) => v4.to_string(),
            IpAddr::V6(v6) => format!("[{v6}]"),
        });
    }
    let name = host.strip_suffix('.').unwrap_or(host);
    let valid = !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        });
    valid.then(|| host.to_string())
}

#[cfg(any(feature = "stm-udp-receiver", feature = "stm-udp-sender"))]
pub(crate) fn gst_error_to_io(err: &gstreamer::message::Error) -> std::io::Error {
    use gstreamer::prelude::*;
    let src = err
        .src()
        .map(|s| s.path_string().to_string())
        .unwrap_or_else(|| "unknown".to_string());
    let debug = err.debug().map(|d| format!(" ({d})")).unwrap_or_default();
    std::io::Error::other(format!(
        "GStreamer pipeline error from {src}: {}{debug}",
        err.error()
    ))
}

#[cfg(any(feature = "stm-udp-receiver", feature = "stm-udp-sender"))]
pub(crate) fn set_pipeline_state(
    pipeline: &gstreamer::Pipeline,
    state: gstreamer::State,
) -> std::io::Result<()> {
    use gstreamer::prelude::ElementExt;
    pipeline.set_state(state).map(|_| ()).map_err(|e| {
        std::io::Error::other(format!("Failed to set state to GStreamer pipeline: {e}"))
    })
}

cfg_if::cfg_if! {
    if #[cfg(feature = "stm-udp-sender")] {
        pub mod control;
        pub mod sender;
    }
}

#[cfg(feature = "stm-udp-receiver")]
pub mod receiver;

#[cfg(feature = "stm-webrtc-sender")]
pub mod webrtc;

/// Initialize GStreamer once in your binary
pub fn init() -> std::io::Result<()> {
    gstreamer::init().map_err(|e| std::io::Error::other(format!("gst init failed: {e:?}")))
}
