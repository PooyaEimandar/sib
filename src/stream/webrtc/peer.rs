//! One str0m peer connection per offer: its sockets, its task, and the
//! handle the session drives it through.

use super::events::{
    DataChannelMessageCallback, DataChannelPayload, IceConnectionState, IceGatheringState,
    PeerConnectionState, SessionEvent, SessionEventCallback,
};
use super::media::{MediaFrame, SampleTrack};
use super::signalling::{IceCandidateWire, MAX_REMOTE_CANDIDATES, Outbox, WsCtx, WsMsg};
use super::stun::{
    STUN_ATTEMPTS, STUN_RTO, StunQuery, parse_stun_binding_response, resolve_stun_servers,
    stun_binding_request,
};
use bytes::Bytes;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::Poll;
use std::time::{Duration, Instant};
use str0m::change::SdpOffer;
use str0m::channel::ChannelId;
use str0m::format::Codec;
use str0m::media::{Direction, Frequency, MediaAdded, MediaKind, MediaTime, Mid, Pt};
use str0m::net::{DatagramRecv, Protocol, Receive, Transmit};
use str0m::{Candidate, Event, Input, Output, Rtc, RtcConfig};
use tokio::net::UdpSocket;
use tokio::sync::{Mutex, Notify, mpsc};
use tracing::{debug, info, warn};

/// Time a peer may take to connect, or to reconnect after losing its
/// connection, before it is failed and closed.
const PEER_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const PEER_RECONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Time a closing peer may take to send its goodbyes.
const PEER_CLOSE_TIMEOUT: Duration = Duration::from_secs(2);

/// Encoded frames queued for a peer's task before new ones are dropped.
const PEER_MEDIA_QUEUE: usize = 64;

/// Consecutive socket errors after which a peer is failed.
const PEER_MAX_SOCKET_ERRORS: u32 = 100;

/// Largest UDP datagram a peer reads.
const PEER_MTU: usize = 2048;

/// Datagrams a peer handles in a row before it gives queued media a turn.
const PEER_RECV_BURST: usize = 64;

enum PeerCmd {
    RemoteCandidate(Candidate),
    Close,
}

/// The session's side of one peer connection, whose str0m instance and
/// sockets are owned by its task. Dropping the handle closes the connection.
pub(super) struct PeerHandle {
    pub(super) pc_id: u64,
    cmds: mpsc::Sender<PeerCmd>,
    media: mpsc::Sender<MediaFrame>,
    task: Option<tokio::task::JoinHandle<()>>,
    /// The host candidate addresses the peer's sockets are bound to; only
    /// tests read them from the handle (the peer task keeps its own copy).
    #[cfg(test)]
    pub(super) local_addrs: Vec<SocketAddr>,
}

impl PeerHandle {
    pub(super) fn track(&self, kind: MediaKind) -> SampleTrack {
        SampleTrack {
            kind,
            tx: self.media.clone(),
        }
    }

    /// Hands a trickled remote candidate to the peer; `false` if it is gone.
    pub(super) fn add_remote_candidate(&self, candidate: Candidate) -> bool {
        self.cmds
            .try_send(PeerCmd::RemoteCandidate(candidate))
            .is_ok()
    }

    /// Closes the connection, letting the peer send its goodbyes (RTCP BYE,
    /// DTLS close_notify) for up to [`PEER_CLOSE_TIMEOUT`]. On return the
    /// task has ended, and its sockets (and their ports) are released.
    pub(super) async fn close(mut self) {
        let _ = self.cmds.try_send(PeerCmd::Close);
        if let Some(mut task) = self.task.take()
            && tokio::time::timeout(PEER_CLOSE_TIMEOUT, &mut task)
                .await
                .is_err()
        {
            task.abort();
            // An aborted task ends at its next await.
            let _ = task.await;
        }
    }
}

/// Closes a peer in the background (it may take up to
/// [`PEER_CLOSE_TIMEOUT`]), so the session loop does not wait for it.
pub(super) fn spawn_close_peer(peer: PeerHandle) {
    drop(tokio::spawn(peer.close()));
}

/// Tells the session that a peer task ended, also when it was aborted.
struct PeerExit {
    pc_id: u64,
    tx: mpsc::UnboundedSender<u64>,
}

impl Drop for PeerExit {
    fn drop(&mut self) {
        let _ = self.tx.send(self.pc_id);
    }
}

/// Media the peer sends on one m-line: where, with which payload type, and
/// the RTP clock so far.
#[derive(Default)]
struct MediaOut {
    mid: Option<Mid>,
    pt: Option<Pt>,
    ticks: u64,
    /// Whether a frame was already dropped for lack of a negotiated codec.
    warned: bool,
}

impl MediaOut {
    /// The RTP time for a frame starting now, advancing the clock past it.
    fn advance(&mut self, duration: Duration, clock: Frequency) -> MediaTime {
        let start = self.ticks;
        let ticks = duration.as_nanos() * u128::from(clock.get()) / 1_000_000_000;
        self.ticks = start.saturating_add(u64::try_from(ticks).unwrap_or(u64::MAX));
        MediaTime::new(start, clock)
    }
}

/// The addresses peers offer as host candidates: the source address of the
/// default IPv4 and IPv6 routes (a connected UDP socket reveals it; nothing
/// is sent), and IPv4 loopback for clients on this host.
fn host_candidate_ips() -> Vec<IpAddr> {
    let probes: [(SocketAddr, SocketAddr); 2] = [
        (
            (Ipv4Addr::UNSPECIFIED, 0).into(),
            // TEST-NET-1, never answered
            (Ipv4Addr::new(192, 0, 2, 1), 9).into(),
        ),
        (
            (Ipv6Addr::UNSPECIFIED, 0).into(),
            // documentation prefix, never answered
            (Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1), 9).into(),
        ),
    ];
    let mut ips = Vec::new();
    for (bind, probe) in probes {
        let Ok(socket) = std::net::UdpSocket::bind(bind) else {
            continue;
        };
        if socket.connect(probe).is_ok()
            && let Ok(local) = socket.local_addr()
            && !local.ip().is_unspecified()
            && !local.ip().is_loopback()
        {
            ips.push(local.ip());
        }
    }
    ips.push(IpAddr::V4(Ipv4Addr::LOCALHOST));
    ips
}

fn udp_bind_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

/// Binds one UDP socket per address in `ips`, all on the first port in
/// `min..=max` that is free on every one of them. Addresses this host cannot
/// bind at all are skipped.
fn bind_ice_sockets(min: u16, max: u16, ips: &[IpAddr]) -> std::io::Result<Vec<UdpSocket>> {
    for port in min..=max {
        let mut bound = Vec::new();
        let mut busy = false;
        for ip in ips {
            match std::net::UdpSocket::bind((*ip, port)) {
                Ok(socket) => bound.push(socket),
                Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
                    busy = true;
                    break;
                }
                Err(e) => debug!("ICE: cannot bind {ip}:{port}: {e}"),
            }
        }
        if busy || bound.is_empty() {
            continue;
        }
        return bound
            .into_iter()
            .map(|socket| {
                socket.set_nonblocking(true)?;
                UdpSocket::from_std(socket)
            })
            .collect();
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AddrInUse,
        format!("no free UDP port for ICE in {min}..={max}"),
    ))
}

/// Receives one datagram from whichever socket has one first: its length,
/// its source, and the index of the socket. Sockets are polled starting at
/// `first`, which callers rotate so a flooded socket cannot starve the rest.
pub(super) async fn recv_from_any(
    sockets: &[UdpSocket],
    buf: &mut [u8],
    first: usize,
) -> std::io::Result<(usize, SocketAddr, usize)> {
    let first = first.checked_rem(sockets.len()).unwrap_or(0);
    std::future::poll_fn(|cx| {
        let order = (first..sockets.len()).chain(0..first);
        for (i, socket) in order.filter_map(|i| Some((i, sockets.get(i)?))) {
            let mut read = tokio::io::ReadBuf::new(buf);
            match socket.poll_recv_from(cx, &mut read) {
                Poll::Ready(Ok(source)) => {
                    return Poll::Ready(Ok((read.filled().len(), source, i)));
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => {}
            }
        }
        Poll::Pending
    })
    .await
}

/// The payload type to send `codec` with on `mid`, as negotiated. For H264,
/// packetization mode 1 is preferred: the encoder's access units seldom fit
/// one packet.
fn negotiated_pt(rtc: &mut Rtc, mid: Mid, codec: Codec) -> Option<Pt> {
    let writer = rtc.writer(mid)?;
    let params: Vec<_> = writer
        .payload_params()
        .filter(|p| p.spec().codec == codec)
        .collect();
    params
        .iter()
        .find(|p| codec != Codec::H264 || p.spec().format.packetization_mode == Some(1))
        .or(params.first())
        .map(|p| p.pt())
}

/// Drives one str0m peer connection: its sockets, timers, STUN queries,
/// commands and media from the session, and the events it reports back.
struct PeerTask {
    rtc: Rtc,
    sockets: Vec<UdpSocket>,
    local_addrs: Vec<SocketAddr>,
    ws_id: u64,
    pc_id: u64,
    outbox: Outbox,
    on_event: Option<SessionEventCallback>,
    dc_next_id: Arc<AtomicU64>,
    on_dc_message: Option<DataChannelMessageCallback>,
    keyframes: Arc<Notify>,
    exits: mpsc::UnboundedSender<u64>,
    /// The remote's first m-line, for the candidates trickled to it.
    first_mid: Option<String>,
    stun_urls: Vec<String>,
    stun: Vec<StunQuery>,
    gathering: IceGatheringState,
    channels: HashMap<ChannelId, u64>,
    video: MediaOut,
    audio: MediaOut,
    state: PeerConnectionState,
    /// When the peer must be connected by, or fail.
    deadline: Option<Instant>,
}

impl PeerTask {
    fn emit(&self, event: SessionEvent) {
        if let Some(cb) = self.on_event.as_ref() {
            cb(event);
        }
    }

    fn set_state(&mut self, state: PeerConnectionState) {
        if self.state == state {
            return;
        }
        self.state = state;
        info!("[pc#{}] state: {state:?}", self.pc_id);
        self.emit(SessionEvent::PcState {
            ws_id: self.ws_id,
            pc_id: self.pc_id,
            state,
        });
        self.outbox
            .send(WsMsg::Info(format!("PC state: {state:?}")));
    }

    fn set_ice_state(&mut self, state: IceConnectionState) {
        info!("[pc#{}] ice conn state: {state:?}", self.pc_id);
        self.emit(SessionEvent::IceState {
            ws_id: self.ws_id,
            pc_id: self.pc_id,
            state,
        });
        self.outbox
            .send(WsMsg::Info(format!("ICE conn state: {state:?}")));
    }

    fn set_gathering(&mut self, state: IceGatheringState) {
        if self.gathering == state {
            return;
        }
        self.gathering = state;
        info!("[pc#{}] ice gathering state: {state:?}", self.pc_id);
        self.emit(SessionEvent::IceGatheringState {
            ws_id: self.ws_id,
            pc_id: self.pc_id,
            state,
        });
        self.outbox
            .send(WsMsg::Info(format!("ICE gathering: {state:?}")));
    }

    async fn run(
        mut self,
        mut cmds: mpsc::Receiver<PeerCmd>,
        mut media: mpsc::Receiver<MediaFrame>,
    ) {
        let _exit = PeerExit {
            pc_id: self.pc_id,
            tx: self.exits.clone(),
        };
        self.deadline = Some(Instant::now() + PEER_CONNECT_TIMEOUT);

        // STUN names resolve inside the loop, so ICE checks and commands are
        // answered meanwhile.
        self.set_gathering(IceGatheringState::Gathering);
        let stun_urls = std::mem::take(&mut self.stun_urls);
        let mut resolving = std::pin::pin!(resolve_stun_servers(&stun_urls));
        let mut resolved = false;

        let mut buf = vec![0u8; PEER_MTU];
        let mut socket_errors = 0;
        let mut media_open = true;
        // Datagrams handled since media was last drained.
        let mut recv_burst = 0usize;
        let end = loop {
            let timeout = match self.drain().await {
                Ok(t) => t,
                Err(end) => break end,
            };
            let wake = std::iter::once(timeout)
                .chain(self.stun.iter().map(|q| q.next_send))
                .chain(self.deadline)
                .min()
                .unwrap_or(timeout);

            // Timers run on every turn once due, not only when their select
            // branch wins: a flood of datagrams to this (predictable) port
            // keeps the network branch always ready and would otherwise
            // starve the connect deadline and str0m's timeouts.
            let now = Instant::now();
            if wake <= now {
                if let Err(end) = self.on_timer(now).await {
                    break end;
                }
                // Yields once the task's budget is spent, so this path can
                // never monopolize the shard's thread.
                tokio::task::coop::consume_budget().await;
                continue;
            }
            // Likewise, queued media gets a turn after a burst of datagrams.
            if recv_burst >= PEER_RECV_BURST {
                recv_burst = 0;
                for _ in 0..PEER_MEDIA_QUEUE {
                    match media.try_recv() {
                        Ok(frame) => self.write_media(frame),
                        Err(mpsc::error::TryRecvError::Empty) => break,
                        Err(mpsc::error::TryRecvError::Disconnected) => {
                            media_open = false;
                            break;
                        }
                    }
                }
                tokio::task::coop::consume_budget().await;
                continue;
            }

            // Biased: control first, then network input, then timers, and
            // media last, so a busy encoder cannot starve the connection.
            tokio::select! {
                biased;

                cmd = cmds.recv() => match cmd {
                    Some(PeerCmd::RemoteCandidate(c)) => self.rtc.add_remote_candidate(c),
                    Some(PeerCmd::Close) | None => break PeerConnectionState::Closed,
                },

                received = recv_from_any(&self.sockets, &mut buf, recv_burst) => {
                    recv_burst += 1;
                    match received {
                        Ok((n, source, socket)) => {
                            socket_errors = 0;
                            if let Err(e) = self.receive(&buf[..n], source, socket) {
                                warn!("[pc#{}] input failed: {e}", self.pc_id);
                                break PeerConnectionState::Failed;
                            }
                        }
                        // UDP reports earlier ICMP errors here; they are not fatal.
                        Err(e) => {
                            socket_errors += 1;
                            debug!("[pc#{}] socket error: {e}", self.pc_id);
                            if socket_errors >= PEER_MAX_SOCKET_ERRORS {
                                break PeerConnectionState::Failed;
                            }
                        }
                    }
                }

                servers = &mut resolving, if !resolved => {
                    resolved = true;
                    self.start_stun(servers);
                }

                _ = tokio::time::sleep_until(wake.into()) => {
                    if let Err(end) = self.on_timer(Instant::now()).await {
                        break end;
                    }
                }

                frame = media.recv(), if media_open => {
                    recv_burst = 0;
                    match frame {
                        Some(frame) => self.write_media(frame),
                        None => media_open = false,
                    }
                }
            }
        };
        self.shutdown(end).await;
    }

    /// Runs the timers due at `now`: the connect deadline, STUN
    /// retransmissions and str0m's own timeout. Returns the state to end in.
    async fn on_timer(&mut self, now: Instant) -> Result<(), PeerConnectionState> {
        if self.deadline.is_some_and(|d| d <= now) {
            warn!(
                "[pc#{}] not connected in time ({:?})",
                self.pc_id, self.state
            );
            return Err(PeerConnectionState::Failed);
        }
        self.send_stun(now).await;
        if let Err(e) = self.rtc.handle_input(Input::Timeout(now)) {
            warn!("[pc#{}] timeout handling failed: {e}", self.pc_id);
            return Err(PeerConnectionState::Failed);
        }
        Ok(())
    }

    /// Polls str0m until it asks for a timeout, sending its datagrams and
    /// handling its events. Returns that timeout, or the state to end in.
    async fn drain(&mut self) -> Result<Instant, PeerConnectionState> {
        loop {
            if !self.rtc.is_alive() {
                return Err(PeerConnectionState::Closed);
            }
            match self.rtc.poll_output() {
                Ok(Output::Timeout(t)) => return Ok(t),
                Ok(Output::Transmit(t)) => self.transmit(t).await,
                Ok(Output::Event(e)) => {
                    if let Some(end) = self.handle_event(e) {
                        return Err(end);
                    }
                }
                Err(e) => {
                    warn!("[pc#{}] {e}", self.pc_id);
                    return Err(PeerConnectionState::Failed);
                }
            }
        }
    }

    async fn transmit(&self, t: Transmit) {
        let socket = self
            .local_addrs
            .iter()
            .position(|a| *a == t.source)
            .and_then(|i| self.sockets.get(i));
        let Some(socket) = socket else {
            debug!("[pc#{}] no socket for {}", self.pc_id, t.source);
            return;
        };
        if let Err(e) = socket.send_to(&t.contents, t.destination).await {
            debug!("[pc#{}] send to {} failed: {e}", self.pc_id, t.destination);
        }
    }

    fn receive(
        &mut self,
        data: &[u8],
        source: SocketAddr,
        socket: usize,
    ) -> Result<(), str0m::RtcError> {
        let Some(&destination) = self.local_addrs.get(socket) else {
            return Ok(());
        };
        if self.stun_response(data, source, socket) {
            return Ok(());
        }
        // Anything that is not STUN, DTLS, RTP or RTCP is dropped.
        let Ok(contents) = DatagramRecv::try_from(data) else {
            return Ok(());
        };
        self.rtc.handle_input(Input::Receive(
            Instant::now(),
            Receive {
                proto: Protocol::Udp,
                source,
                destination,
                contents,
            },
        ))
    }

    /// Returns the event's terminal state, if it ends the connection.
    fn handle_event(&mut self, event: Event) -> Option<PeerConnectionState> {
        match event {
            Event::IceConnectionStateChange(state) => {
                self.set_ice_state(state.into());
                match state {
                    str0m::IceConnectionState::Checking => {
                        if self.state == PeerConnectionState::New {
                            self.set_state(PeerConnectionState::Connecting);
                        }
                    }
                    str0m::IceConnectionState::Disconnected => {
                        if self.state == PeerConnectionState::Connected {
                            self.set_state(PeerConnectionState::Disconnected);
                            self.deadline = Some(Instant::now() + PEER_RECONNECT_TIMEOUT);
                        }
                    }
                    str0m::IceConnectionState::Connected | str0m::IceConnectionState::Completed => {
                        if self.state == PeerConnectionState::Disconnected {
                            self.set_state(PeerConnectionState::Connected);
                            self.deadline = None;
                        }
                    }
                    str0m::IceConnectionState::New => {}
                }
            }
            Event::Connected => {
                self.set_state(PeerConnectionState::Connected);
                self.deadline = None;
                // A viewer can show nothing until its first keyframe.
                self.keyframes.notify_one();
            }
            Event::MediaAdded(added) => self.media_added(added),
            Event::KeyframeRequest(req) => {
                if Some(req.mid) == self.video.mid {
                    self.keyframes.notify_one();
                }
            }
            Event::ChannelOpen(id, label) => {
                let dc_id = self.dc_next_id.fetch_add(1, Ordering::Relaxed);
                self.channels.insert(id, dc_id);
                info!("[dc#{dc_id}] opened label={label}");
                self.emit(SessionEvent::DataChannelOpen {
                    ws_id: self.ws_id,
                    pc_id: self.pc_id,
                    dc_id,
                    label,
                });
            }
            Event::ChannelData(data) => {
                if let (Some(&dc_id), Some(cb)) =
                    (self.channels.get(&data.id), self.on_dc_message.as_ref())
                {
                    let payload = if data.binary {
                        DataChannelPayload::Binary(Bytes::from(data.data))
                    } else {
                        match String::from_utf8(data.data) {
                            Ok(text) => DataChannelPayload::Text(text),
                            Err(e) => DataChannelPayload::Binary(Bytes::from(e.into_bytes())),
                        }
                    };
                    cb(dc_id, payload);
                }
            }
            Event::ChannelClose(id) => {
                if let Some(dc_id) = self.channels.remove(&id) {
                    info!("[dc#{dc_id}] closed");
                }
            }
            Event::Closed => return Some(PeerConnectionState::Closed),
            _ => {}
        }
        None
    }

    /// Records the m-lines the client offered to receive on and the payload
    /// types negotiated for them.
    fn media_added(&mut self, added: MediaAdded) {
        if !matches!(added.direction, Direction::SendOnly | Direction::SendRecv) {
            return;
        }
        let (out, codec, name) = match added.kind {
            MediaKind::Video => (&mut self.video, Codec::H264, "video"),
            MediaKind::Audio => (&mut self.audio, Codec::Opus, "audio"),
        };
        if out.mid.is_some() {
            return;
        }
        out.mid = Some(added.mid);
        out.pt = negotiated_pt(&mut self.rtc, added.mid, codec);
        let msg = match out.pt {
            Some(pt) => format!("Negotiated {name} PT: {}", *pt),
            None => format!("The client accepts no {codec:?} {name}; it gets none"),
        };
        info!("[pc#{}] {msg}", self.pc_id);
        self.outbox.send(WsMsg::Info(msg));
    }

    fn write_media(&mut self, frame: MediaFrame) {
        let (out, clock) = match frame.kind {
            MediaKind::Video => (&mut self.video, Frequency::NINETY_KHZ),
            MediaKind::Audio => (&mut self.audio, Frequency::FORTY_EIGHT_KHZ),
        };
        let time = out.advance(frame.duration, clock);
        // Until ICE and DTLS are up, frames are dropped, as a browser would.
        if !self.rtc.is_connected() {
            return;
        }
        let (Some(mid), Some(pt)) = (out.mid, out.pt) else {
            if !out.warned {
                out.warned = true;
                debug!(
                    "[pc#{}] dropping {:?}: not negotiated",
                    self.pc_id, frame.kind
                );
            }
            return;
        };
        let Some(writer) = self.rtc.writer(mid) else {
            return;
        };
        if let Err(e) = writer.write(pt, Instant::now(), time, &frame.data[..]) {
            debug!("[pc#{}] writing {:?} failed: {e}", self.pc_id, frame.kind);
        }
    }

    /// Starts a binding request to each STUN server from each socket that can
    /// reach it; the first go out at the next timer.
    fn start_stun(&mut self, servers: Vec<SocketAddr>) {
        let now = Instant::now();
        for server in servers {
            for (socket, local) in self.local_addrs.iter().enumerate() {
                if local.is_ipv4() == server.is_ipv4()
                    && local.ip().is_loopback() == server.ip().is_loopback()
                {
                    self.stun.push(StunQuery {
                        socket,
                        server,
                        tx_id: rand::random(),
                        sent: 0,
                        next_send: now,
                    });
                }
            }
        }
        if self.stun.is_empty() {
            self.set_gathering(IceGatheringState::Complete);
        }
    }

    /// Sends the binding requests that are due and gives up on the queries
    /// that ran out of attempts.
    async fn send_stun(&mut self, now: Instant) {
        if self.stun.is_empty() {
            return;
        }
        self.stun
            .retain(|q| q.sent < STUN_ATTEMPTS || q.next_send > now);
        for q in self.stun.iter_mut().filter(|q| q.next_send <= now) {
            if let Some(socket) = self.sockets.get(q.socket)
                && let Err(e) = socket
                    .send_to(&stun_binding_request(&q.tx_id), q.server)
                    .await
            {
                debug!("[pc#{}] STUN to {} failed: {e}", self.pc_id, q.server);
            }
            q.next_send = now + STUN_RTO.saturating_mul(1 << q.sent);
            q.sent += 1;
        }
        if self.stun.is_empty() {
            self.set_gathering(IceGatheringState::Complete);
        }
    }

    /// Handles a datagram that answers one of our STUN queries; returns
    /// whether it did. The learned address becomes a server-reflexive
    /// candidate, trickled to the client.
    fn stun_response(&mut self, data: &[u8], source: SocketAddr, socket: usize) -> bool {
        let Some(i) = self.stun.iter().position(|q| {
            q.server == source
                && q.socket == socket
                && parse_stun_binding_response(data, &q.tx_id).is_some()
        }) else {
            return false;
        };
        let q = self.stun.swap_remove(i);
        let base = self.local_addrs[q.socket];
        if let Some(mapped) = parse_stun_binding_response(data, &q.tx_id)
            && mapped != base
        {
            match Candidate::server_reflexive(mapped, base, "udp") {
                Ok(candidate) => {
                    if let Some(added) = self.rtc.add_local_candidate(candidate) {
                        let wire = IceCandidateWire {
                            candidate: added.to_sdp_string(),
                            sdp_mid: self.first_mid.clone(),
                            sdp_mline_index: Some(0),
                            username_fragment: None,
                        };
                        self.outbox.send(WsMsg::Ice(wire));
                    }
                }
                Err(e) => debug!("[pc#{}] STUN mapped {mapped}: {e}", self.pc_id),
            }
        }
        if self.stun.is_empty() {
            self.set_gathering(IceGatheringState::Complete);
        }
        true
    }

    /// Closes the connection, sending what closing queues (RTCP BYE, DTLS
    /// close_notify), and reports the final state.
    async fn shutdown(&mut self, end: PeerConnectionState) {
        if self.rtc.is_alive() {
            if let Err(e) = self.rtc.close() {
                debug!("[pc#{}] close: {e}", self.pc_id);
            }
            // Bounded: closing produces a handful of datagrams.
            for _ in 0..1024 {
                match self.rtc.poll_output() {
                    Ok(Output::Transmit(t)) => self.transmit(t).await,
                    Ok(Output::Event(_)) => {}
                    Ok(Output::Timeout(_)) | Err(_) => break,
                }
            }
        }
        if end == PeerConnectionState::Failed {
            self.set_ice_state(IceConnectionState::Failed);
        } else {
            self.set_ice_state(IceConnectionState::Closed);
        }
        self.set_state(end);
    }
}

/// Starts a peer connection for a browser's offer, stores it in `ctx`, and
/// sends the answer. Returns the tracks the stream runtime writes to.
pub(super) async fn negotiate(
    ctx: &WsCtx,
    offer_sdp: String,
) -> std::io::Result<(SampleTrack, SampleTrack)> {
    let offer = SdpOffer::from_sdp_string(&offer_sdp)
        .map_err(|e| std::io::Error::other(format!("offer parse: {e}")))?;
    let first_mid = offer_sdp
        .lines()
        .find_map(|l| l.trim().strip_prefix("a=mid:").map(str::to_owned));

    let _ = ctx
        .outbox
        .send(WsMsg::Info("Selected video codec: H264".into()));
    let _ = ctx
        .outbox
        .send(WsMsg::Info("Selected audio codec: Opus".into()));

    let mut rtc = RtcConfig::new()
        .clear_codecs()
        .enable_h264(true)
        .enable_opus(true, false)
        .build(Instant::now());

    let sockets = {
        // Holding the lock while binding keeps two sessions from probing the
        // same free port.
        let _bind = udp_bind_lock().lock().await;
        bind_ice_sockets(ctx.cfg.udp_min, ctx.cfg.udp_max, &host_candidate_ips())?
    };
    let mut local_addrs = Vec::with_capacity(sockets.len());
    for socket in &sockets {
        let addr = socket.local_addr()?;
        local_addrs.push(addr);
        match Candidate::host(addr, "udp") {
            Ok(candidate) => {
                rtc.add_local_candidate(candidate);
            }
            Err(e) => warn!("ICE: no host candidate for {addr}: {e}"),
        }
    }

    let answer = rtc
        .sdp_api()
        .accept_offer(offer)
        .map_err(|e| std::io::Error::other(format!("accept offer: {e}")))?;

    let pc_id = ctx.pc_next_id.fetch_add(1, Ordering::Relaxed);
    let (cmd_tx, cmd_rx) = mpsc::channel(MAX_REMOTE_CANDIDATES + 8);
    let (media_tx, media_rx) = mpsc::channel(PEER_MEDIA_QUEUE);
    #[cfg(test)]
    let handle_addrs = local_addrs.clone();
    let task = PeerTask {
        rtc,
        sockets,
        local_addrs,
        ws_id: ctx.ws_id,
        pc_id,
        outbox: ctx.outbox.clone(),
        on_event: ctx.on_event.clone(),
        dc_next_id: ctx.dc_next_id.clone(),
        on_dc_message: ctx.on_dc_message.clone(),
        keyframes: ctx.keyframes.clone(),
        exits: ctx.peer_exits.clone(),
        first_mid,
        stun_urls: ctx.cfg.stun_urls.clone(),
        stun: Vec::new(),
        gathering: IceGatheringState::New,
        channels: HashMap::new(),
        video: MediaOut::default(),
        audio: MediaOut::default(),
        state: PeerConnectionState::New,
        deadline: None,
    };
    let peer = PeerHandle {
        pc_id,
        cmds: cmd_tx,
        media: media_tx,
        task: Some(tokio::spawn(task.run(cmd_rx, media_rx))),
        #[cfg(test)]
        local_addrs: handle_addrs,
    };
    let tracks = (peer.track(MediaKind::Video), peer.track(MediaKind::Audio));

    // Stored before the answer goes out, so the client's first ICE
    // candidates find the peer.
    *ctx.peer.lock().await = Some(peer);

    if let Some(cb) = ctx.on_event.as_ref() {
        cb(SessionEvent::PcCreated {
            ws_id: ctx.ws_id,
            pc_id,
        });
    }

    ctx.outbox.send(WsMsg::Answer(answer.to_sdp_string()));
    Ok(tracks)
}

/// A trickled candidate from the client, or `Ok(None)` for one to skip:
/// the end-of-candidates marker, and mDNS (`.local`) names, which the server
/// cannot resolve (it learns those addresses from the client's checks).
pub(super) fn parse_remote_candidate(candidate: &str) -> std::io::Result<Option<Candidate>> {
    let candidate = candidate.trim();
    let candidate = candidate.strip_prefix("a=").unwrap_or(candidate);
    if candidate.is_empty() {
        return Ok(None);
    }
    if candidate
        .split_whitespace()
        .nth(4)
        .is_some_and(|addr| addr.ends_with(".local"))
    {
        return Ok(None);
    }
    Candidate::from_sdp_string(candidate)
        .map(Some)
        .map_err(|e| std::io::Error::other(format!("bad ICE candidate: {e}")))
}
