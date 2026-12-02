//! Connection states and the callbacks a `Server` reports through.

use super::config::StreamCtrl;
use bytes::Bytes;
use std::sync::Arc;

/// A peer connection's state, with the meaning of the browser's
/// `RTCPeerConnection.connectionState`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerConnectionState {
    New,
    Connecting,
    Connected,
    Disconnected,
    Failed,
    Closed,
}

/// A peer connection's ICE state, with the meaning of the browser's
/// `RTCPeerConnection.iceConnectionState`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IceConnectionState {
    New,
    Checking,
    Connected,
    Completed,
    Disconnected,
    Failed,
    Closed,
}

impl From<str0m::IceConnectionState> for IceConnectionState {
    fn from(state: str0m::IceConnectionState) -> Self {
        match state {
            str0m::IceConnectionState::New => Self::New,
            str0m::IceConnectionState::Checking => Self::Checking,
            str0m::IceConnectionState::Connected => Self::Connected,
            str0m::IceConnectionState::Completed => Self::Completed,
            str0m::IceConnectionState::Disconnected => Self::Disconnected,
        }
    }
}

/// Progress gathering the server's own ICE candidates: host candidates are
/// known at once, server-reflexive ones once the STUN servers answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IceGatheringState {
    New,
    Gathering,
    Complete,
}

#[derive(Debug, Clone)]
pub enum SessionEvent {
    WsAccepted {
        ws_id: u64,
    },
    WsClosed {
        ws_id: u64,
        reason: Option<String>,
    },
    WsProtocolError {
        ws_id: u64,
        message: String,
    },

    PcCreated {
        ws_id: u64,
        pc_id: u64,
    },
    PcClosed {
        ws_id: u64,
        pc_id: u64,
        reason: Option<String>,
    },

    PcState {
        ws_id: u64,
        pc_id: u64,
        state: PeerConnectionState,
    },
    IceState {
        ws_id: u64,
        pc_id: u64,
        state: IceConnectionState,
    },
    IceGatheringState {
        ws_id: u64,
        pc_id: u64,
        state: IceGatheringState,
    },

    DataChannelOpen {
        ws_id: u64,
        pc_id: u64,
        dc_id: u64,
        label: String,
    },

    StreamCtrlApplied {
        ws_id: u64,
        pc_id: Option<u64>,
        prev: StreamCtrl,
        next: StreamCtrl,
        restarted: bool,
    },
}

pub type SessionEventCallback = Arc<dyn Fn(SessionEvent) + Send + Sync + 'static>;

#[derive(Debug, Clone)]
pub enum DataChannelPayload {
    Text(String),
    Binary(Bytes),
}

pub type DataChannelMessageCallback =
    Arc<dyn Fn(u64 /*id*/, DataChannelPayload /*payload*/) + Send + Sync + 'static>;
