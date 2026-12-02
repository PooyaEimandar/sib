//! Server configuration: ICE ports, signalling access, audio source, the
//! initial stream settings and the RTMP target.

use super::gst_util::{gst_has_element, redact};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

/// Where the audio track comes from.
///
/// The source is opened once, however many viewers watch: one shared capture
/// is Opus-encoded once for every viewer, and the RTMP broadcast takes its
/// raw audio. The capture runs while a viewer streams or RTMP broadcasts.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum AudioSource {
    /// No audio: nothing opens an audio device, sessions stream video only,
    /// and an RTMP broadcast carries silence. The default.
    #[default]
    Disabled,
    /// The platform's default audio source: on Windows the system output
    /// (`wasapi2src loopback=true`); elsewhere `autoaudiosrc`, which is the
    /// default capture *input*, usually the MICROPHONE.
    Platform,
    /// A GStreamer source description chosen by the server operator, such
    /// as `pulsesrc device=alsa_output.pci.monitor` (never from a client).
    Custom(String),
}

impl AudioSource {
    /// The source's `gst-launch` description, `Ok(None)` when audio is
    /// disabled, or an error when this host lacks the source.
    pub(super) fn launch_desc(&self) -> std::io::Result<Option<String>> {
        match self {
            Self::Disabled => Ok(None),
            Self::Platform => {
                let (desc, factory) = if cfg!(target_os = "windows") {
                    ("wasapi2src loopback=true", "wasapi2src")
                } else {
                    ("autoaudiosrc", "autoaudiosrc")
                };
                if gst_has_element(factory) {
                    Ok(Some(desc.to_owned()))
                } else {
                    Err(std::io::Error::other(format!(
                        "Missing {factory}. Install the GStreamer audio plugins."
                    )))
                }
            }
            Self::Custom(desc) if desc.trim().is_empty() => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "custom audio source is empty",
            )),
            Self::Custom(desc) => Ok(Some(desc.clone())),
        }
    }
}

/// Public webRTC server config
///
/// The defaults are closed: at most 8 sessions, no audio, and signaling only
/// from loopback clients until `auth_token` is set (or `allow_unauthenticated`
/// is set explicitly).
///
/// Upgrading: `allowed_origins` alone no longer opens signaling to remote
/// clients. A remote deployment that relied on it must now set `auth_token`
/// or `allow_unauthenticated` as well.
#[derive(Debug, Clone)]
pub struct ServerConfig {
    /// UDP port range for ICE. Each peer connection binds one port in this
    /// range on each of its host candidate addresses: the source address of
    /// the default IPv4 and IPv6 routes, and IPv4 loopback. Other interfaces
    /// are not used. The range size also caps the number of sessions.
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
    /// `Sec-WebSocket-Protocol` header.
    ///
    /// When `None` (or empty), only clients connecting from a loopback address
    /// are accepted, unless `allow_unauthenticated` is set. If, in addition,
    /// `allowed_origins` is empty, the request's `Host` and any `Origin` must
    /// name loopback too (`localhost`, a name under `.localhost`, or a
    /// loopback address). A reverse proxy on the same host connects from
    /// loopback but forwards the public `Host` and `Origin`, so it is refused
    /// with 403 then: behind one, set `auth_token`, `allowed_origins` (with
    /// the public origin), or `allow_unauthenticated` (and authenticate in
    /// the proxy).
    pub auth_token: Option<String>,

    /// Accept WS signaling from any address without an `auth_token`. Anyone
    /// who can reach the port can then watch the screen. Default `false`.
    pub allow_unauthenticated: bool,

    /// Allowed `Origin` header values (exact match). This blocks cross-site
    /// pages, not other clients (which choose their own `Origin`), so it is
    /// not authentication.
    pub allowed_origins: Vec<String>,

    /// Maximum number of concurrent WS sessions (default 8). `0` means as
    /// many as the UDP port range has ports; the range size also caps any
    /// larger value. Each session runs its own encoder.
    pub max_sessions: u64,

    /// Maximum bytes in one complete signaling message, across all fragments.
    pub max_message_size: usize,
    /// Maximum data frames in one signaling message. Must be nonzero.
    pub max_message_fragments: usize,

    /// The audio track's source. Default [`AudioSource::Disabled`].
    pub audio: AudioSource,

    /// How often the server pings each WebSocket client. Zero disables pings
    /// and the idle timeout.
    pub ws_ping_interval: Duration,
    /// A session that receives nothing (not even a pong) for this long is
    /// closed, which stops its capture. Zero disables the timeout.
    pub ws_idle_timeout: Duration,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            udp_min: 50000,
            udp_max: 50100,
            stun_urls: vec!["stun:stun.l.google.com:19302".into()],
            auth_token: None,
            allow_unauthenticated: false,
            allowed_origins: Vec::new(),
            max_sessions: 8,
            max_message_size: 1024 * 1024,
            max_message_fragments: 128,
            audio: AudioSource::Disabled,
            ws_ping_interval: Duration::from_secs(15),
            ws_idle_timeout: Duration::from_secs(45),
        }
    }
}

impl ServerConfig {
    /// Whether WS upgrades must present a (nonempty) token.
    pub(super) fn has_auth_token(&self) -> bool {
        self.auth_token.as_deref().is_some_and(|t| !t.is_empty())
    }

    /// Ports in the ICE range; each live peer connection holds one.
    pub(super) fn udp_port_count(&self) -> u64 {
        if self.udp_max < self.udp_min {
            return 0;
        }
        u64::from(self.udp_max - self.udp_min) + 1
    }

    /// The session cap actually enforced: `max_sessions`, never more than the
    /// UDP range has ports, and never `0` (which `try_reserve` reads as
    /// unlimited).
    pub fn effective_max_sessions(&self) -> u64 {
        let ports = self.udp_port_count().max(1);
        match self.max_sessions {
            0 => ports,
            n => n.min(ports),
        }
    }

    /// Whether a WS client at `peer` may signal without a token: only from
    /// loopback, unless `allow_unauthenticated` is set. (With a token, the
    /// token decides.)
    pub(super) fn admits_unauthenticated(&self, peer: IpAddr) -> bool {
        self.has_auth_token() || self.allow_unauthenticated || peer.to_canonical().is_loopback()
    }

    /// Checks this configuration for serving on `addr`. The `HFactory`
    /// `start_*`/`serve_*` functions call it through [`Server`](super::Server)'s
    /// `on_start`, so a server refuses to start on such an address. Fails for
    /// a non-loopback address without an `auth_token` unless
    /// `allow_unauthenticated` is set, and for an empty UDP port range. (Sessions from non-loopback clients are refused in
    /// that configuration anyway; this reports it at startup.)
    pub fn check_bind_addr(&self, addr: SocketAddr) -> std::io::Result<()> {
        if self.udp_port_count() == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("empty ICE port range {}..={}", self.udp_min, self.udp_max),
            ));
        }
        if !self.admits_unauthenticated(addr.ip()) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "refusing to serve WebRTC screen capture on {addr} without an auth_token; \
                     set ServerConfig.auth_token, bind to loopback, or set \
                     allow_unauthenticated = true"
                ),
            ));
        }
        Ok(())
    }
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
    pub(super) const KBPS_RANGE: (i32, i32) = (300, 100_000);

    /// These settings limited to what the encoders accept: even dimensions
    /// within `DIM_RANGE`, and frame rate and bitrate within their ranges.
    /// Values come from clients, and GStreamer panics on out-of-range
    /// properties.
    pub(super) fn sanitized(&self) -> Self {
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
    pub(super) fn for_capture(&self, capture_fps: i32) -> Self {
        let mut ctrl = self.sanitized();
        ctrl.fps = ctrl.fps.min(capture_fps.max(Self::FPS_RANGE.0));
        ctrl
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
