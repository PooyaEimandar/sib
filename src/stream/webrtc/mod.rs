//! WebRTC screen sharing with an optional RTMP broadcast.
//!
//! - ONE shared screen capture (raw NV12), fanned out to its subscribers
//!   through a broadcast channel (the capture hub).
//! - ONE shared audio capture of [`ServerConfig::audio`], Opus-encoded once
//!   and fanned out to every viewer; the RTMP broadcast takes its raw audio.
//!   Audio is off unless `ServerConfig::audio` names a source; while it is
//!   off, nothing opens an audio device.
//! - Per-WS-session (per-user) encoder pipeline (appsrc -> scale/caps -> H264
//!   encoder -> appsink): each user sets its own bitrate/resolution/fps via
//!   `Ctrl` without affecting the others.
//! - Each hub runs while anything holds a lease on it: a viewer whose media
//!   runs, or the RTMP broadcast. The last lease dropped stops the hub, so
//!   the screen and the audio device are released once no one watches.
//! - The RTMP broadcast, when configured, runs for the server's lifetime:
//!   it starts when the server starts serving (in `HFactory::on_start`,
//!   which every `start_*`/`serve_*` function calls first) and stops when
//!   the server shuts down (when its last clone is dropped). Viewers joining
//!   or leaving never restart it. It runs on a thread of its own.
//!
//! Layout: `config` (settings), `auth` (who may signal), `signalling` (WS
//! messages and their handlers), `server` (the public service and its
//! session loop), `peer` and `stun` (str0m connections), `media` and
//! `encoder` (each viewer's stream), `hub`, `capture` and `audio` (the shared
//! captures), `rtmp` (the broadcast), `control` (pacing), `events` (states
//! and callbacks) and `gst_util` (GStreamer helpers).

mod audio;
mod auth;
mod capture;
mod config;
mod control;
mod encoder;
mod events;
mod gst_util;
mod hub;
mod media;
mod peer;
mod rtmp;
mod server;
mod signalling;
mod stun;

pub use self::config::{AudioSource, RtmpBroadcaster, ServerConfig, StreamCtrl};
pub use self::events::{
    DataChannelMessageCallback, DataChannelPayload, IceConnectionState, IceGatheringState,
    PeerConnectionState, SessionEvent, SessionEventCallback,
};
pub use self::server::Server;
pub use self::signalling::{ClientStats, ServerStats};

// The tests reach every module's items through `use super::*`.
#[cfg(test)]
use self::{
    audio::*, auth::*, capture::*, control::*, encoder::*, gst_util::*, hub::*, media::*, peer::*,
    rtmp::*, server::*, signalling::*, stun::*,
};
#[cfg(test)]
use crate::network::http::session::HAsyncService;
#[cfg(test)]
use gst::prelude::*;
#[cfg(test)]
use gstreamer as gst;
#[cfg(test)]
use gstreamer_app as gst_app;
#[cfg(test)]
use gstreamer_video as gst_video;
#[cfg(test)]
use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicI32, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
#[cfg(test)]
use str0m::{
    Candidate, Event, Input, Output, RtcConfig,
    format::Codec,
    media::{Direction, MediaKind},
};
#[cfg(test)]
use tokio::{
    net::UdpSocket,
    sync::{Mutex, Notify, RwLock, broadcast, mpsc},
};
#[cfg(test)]
use tokio_util::sync::CancellationToken;

#[cfg(test)]
#[path = "../../../tests/unit/stream/webrtc_tests.rs"]
pub mod tests;
