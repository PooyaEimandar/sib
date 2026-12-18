use crate::network::http::server::{H2Config, HFactory};
use crate::stream::webrtc::{DataChannelPayload, Server};
use bytes::Bytes;
use tracing::info;

/// The server half of one WebSocket session, without a socket: messages the
/// session would send arrive on the first receiver, and the ids of peers
/// whose tasks ended on the second.
fn session_ctx(
    on_dc_message: Option<super::DataChannelMessageCallback>,
) -> (
    super::WsCtx,
    tokio::sync::mpsc::Receiver<super::WsMsg>,
    tokio::sync::mpsc::UnboundedReceiver<u64>,
) {
    use super::*;
    let (outbox, out_rx) = Outbox::new(OUTBOX_CAPACITY);
    let (peer_exits, exits_rx) = mpsc::unbounded_channel();
    let ctx = WsCtx {
        ws_id: 1,
        cfg: Arc::new(ServerConfig {
            stun_urls: Vec::new(),
            ..Default::default()
        }),
        outbox,
        ctrl_state: Arc::new(RwLock::new(StreamCtrl::default())),
        capture_fps: StreamCtrl::default().fps,
        peer: Arc::new(Mutex::new(None)),
        remote_candidates: Arc::new(AtomicUsize::new(0)),
        runtime: Arc::new(RwLock::new(None)),
        track_slot: Arc::new(RwLock::new(None)),
        audio_track_slot: Arc::new(RwLock::new(None)),
        keyframes: Arc::new(Notify::new()),
        peer_exits,
        pc_next_id: Arc::new(AtomicU64::new(1)),
        on_event: None,
        dc_next_id: Arc::new(AtomicU64::new(1)),
        on_dc_message,
        last_keyreq_ms: Arc::new(AtomicU64::new(0)),
        last_bitrate_change_ms: Arc::new(AtomicU64::new(0)),
        rtmp: None,
    };
    (ctx, out_rx, exits_rx)
}

/// One masked client-to-server WebSocket frame (mask key zero).
fn client_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mut frame = vec![0x80 | opcode];
    match payload.len() {
        n @ 0..=125 => frame.push(0x80 | n as u8),
        n => {
            frame.push(0x80 | 126);
            frame.extend_from_slice(&(n as u16).to_be_bytes());
        }
    }
    frame.extend_from_slice(&[0, 0, 0, 0]);
    frame.extend_from_slice(payload);
    frame
}

#[test]
#[ignore = "manual signaling server requiring interactive screen and audio capture"]
fn test_webrtc() {
    let cancel_token = tokio_util::sync::CancellationToken::new();
    let mtls = crate::MtlsIdentity::generate(&[], &[], false).expect("generate mTLS identity");

    let html_file = std::path::Path::new(file!())
        .parent()
        .unwrap()
        .join("webrtc.html");

    crate::stream::init().expect("webRTC init failed");
    const ADDRESS_PORT: &str = "127.0.0.1:8080";

    let mut webrtc_server = Server::new(
        Default::default(),
        Default::default(),
        std::fs::read(html_file).ok().map(Bytes::from),
        None, // Some(RtmpBroadcaster {
              //     ingest_url: "".to_owned(),
              //     stream_key: "".to_owned(),
              //     bitrate_kbps: Some(2500),
              //     gop_seconds: Some(2),
              // }),
    );

    webrtc_server.set_on_dc_message(std::sync::Arc::new(|dc_id, payload| match payload {
        DataChannelPayload::Text(s) => info!("[dc#{dc_id}] TEXT: {}", s),
        DataChannelPayload::Binary(b) => info!("[dc#{dc_id}] BIN: {} bytes", b.len()),
    }));

    webrtc_server.set_on_event(std::sync::Arc::new(|ev| {
        info!("[event] {:?}", ev);
    }));

    webrtc_server
        .start_h2_tls(
            ADDRESS_PORT,
            (
                Some(mtls.ca_cert_pem.as_bytes()),
                mtls.server_cert_pem.as_bytes(),
                mtls.server_key_pem.as_bytes(),
            ),
            H2Config::default(),
            cancel_token,
        )
        .expect("start_webrtc_server failed");
}

/// A STUN binding success response to `tx_id` that maps to `mapped`, an
/// IPv4 address, with XOR-MAPPED-ADDRESS.
fn stun_success(tx_id: &[u8; 12], mapped: std::net::SocketAddrV4) -> Vec<u8> {
    let cookie = super::STUN_MAGIC_COOKIE.to_be_bytes();
    let mut msg = vec![0x01, 0x01, 0, 12];
    msg.extend_from_slice(&cookie);
    msg.extend_from_slice(tx_id);
    msg.extend_from_slice(&[0x00, 0x20, 0, 8, 0, 0x01]);
    let port = mapped.port().to_be_bytes();
    msg.extend_from_slice(&[port[0] ^ cookie[0], port[1] ^ cookie[1]]);
    let ip = mapped.ip().octets();
    msg.extend(ip.iter().zip(cookie).map(|(b, m)| b ^ m));
    msg
}

/// Drives the server half of a session against an in-process str0m peer
/// that offers like a browser, over loopback UDP: offer, answer, ICE, DTLS,
/// media out, a keyframe request and data channel messages in, and a STUN
/// server for the server-reflexive candidate. Runs without GStreamer's
/// capture sources, so it needs no screen or microphone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn negotiated_peer_streams_samples_and_receives_data_channel_messages() {
    use super::*;
    use str0m::{
        change::SdpAnswer,
        media::KeyframeRequestKind,
        net::{DatagramRecv, Protocol, Receive},
    };
    use tokio::time::timeout;

    const WAIT: Duration = Duration::from_secs(20);
    // An IDR slice; the frame below carries SPS, PPS and it, Annex-B framed.
    const IDR: &[u8] = &[0x65, 0x88, 0x84, 0x00, 0x33, 0xff, 0xfe, 0xf6, 0xf0, 0xfe];
    let h264_frame: Vec<u8> = [
        &[
            0, 0, 0, 1, 0x67, 0x42, 0xc0, 0x1f, 0xda, 0x01, 0x40, 0x16, 0xe8, 0x40,
        ][..],
        &[0, 0, 0, 1, 0x68, 0xce, 0x3c, 0x80],
        &[0, 0, 0, 1],
        IDR,
    ]
    .concat();
    let mapped: std::net::SocketAddrV4 = "203.0.113.7:40000".parse().unwrap();

    // A STUN server on loopback that maps every request to `mapped`.
    let stun = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let stun_addr = stun.local_addr().unwrap();
    let stun_server = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((n, from)) = stun.recv_from(&mut buf).await {
            if n >= 20 && buf[..2] == [0x00, 0x01] {
                let tx_id: [u8; 12] = buf[8..20].try_into().unwrap();
                let _ = stun.send_to(&stun_success(&tx_id, mapped), from).await;
            }
        }
    });

    // The server half, as a WebSocket session sets it up.
    let (dc_tx, mut dc_rx) = mpsc::unbounded_channel::<(u64, DataChannelPayload)>();
    let (mut ctx, mut out_rx, mut exits_rx) = session_ctx(Some(Arc::new(move |dc_id, payload| {
        let _ = dc_tx.send((dc_id, payload));
    })));
    ctx.cfg = Arc::new(ServerConfig {
        stun_urls: vec![format!("stun:{stun_addr}")],
        ..Default::default()
    });
    let (ev_tx, mut ev_rx) = mpsc::unbounded_channel::<SessionEvent>();
    ctx.on_event = Some(Arc::new(move |ev| {
        let _ = ev_tx.send(ev);
    }));

    // The browser half: receive-only video and audio, and one data channel,
    // with every codec str0m knows.
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let local = socket.local_addr().unwrap();
    let mut client = RtcConfig::new().build(Instant::now());
    client.add_local_candidate(Candidate::host(local, "udp").unwrap());
    let mut api = client.sdp_api();
    let video_mid = api.add_media(MediaKind::Video, Direction::RecvOnly, None, None, None);
    let audio_mid = api.add_media(MediaKind::Audio, Direction::RecvOnly, None, None, None);
    api.add_channel("ctrl".into());
    let (offer, pending) = api.apply().unwrap();

    let (video, audio) = negotiate(&ctx, offer.to_sdp_string()).await.unwrap();
    assert!(ctx.peer.lock().await.is_some());
    // Frames written before the peer connects are dropped, not fatal.
    assert!(video.write(&h264_frame, Duration::from_millis(33)));

    let answer = timeout(WAIT, async {
        loop {
            match out_rx.recv().await {
                Some(WsMsg::Answer(sdp)) => break sdp,
                Some(WsMsg::Error(e)) => panic!("server reported: {e}"),
                Some(_) => {}
                None => panic!("the session closed before answering"),
            }
        }
    })
    .await
    .expect("no answer");
    // The server's host candidates are bound within the configured range.
    let ports = ctx.cfg.udp_min..=ctx.cfg.udp_max;
    let host_ports: Vec<u16> = answer
        .lines()
        .filter_map(|l| l.strip_prefix("a=candidate:"))
        .filter_map(|c| c.split_whitespace().nth(5)?.parse().ok())
        .collect();
    assert!(!host_ports.is_empty(), "no candidates in {answer}");
    assert!(
        host_ports.iter().all(|port| ports.contains(port)),
        "ICE candidates {host_ports:?} left {ports:?}"
    );
    client
        .sdp_api()
        .accept_answer(pending, SdpAnswer::from_sdp_string(&answer).unwrap())
        .unwrap();

    let writer = {
        let frame = h264_frame.clone();
        tokio::spawn(async move {
            loop {
                assert!(video.write(&frame, Duration::from_millis(33)));
                assert!(audio.write(&[0xfc, 0xff, 0xfe], Duration::from_millis(20)));
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
    };

    // Run the client until it has seen everything, relaying the server's
    // trickled candidates (the fake reflexive address is only recorded).
    let mut buf = vec![0u8; 2048];
    let mut video_data = None;
    let mut audio_data = None;
    let mut srflx = Vec::new();
    let mut received = Vec::new();
    let mut sent = false;
    let mut pli_sent = false;
    let mut pli_seen = false;
    timeout(WAIT, async {
        loop {
            let wake = loop {
                match client.poll_output().unwrap() {
                    Output::Timeout(t) => break t,
                    Output::Transmit(t) => {
                        let _ = socket.send_to(&t.contents, t.destination).await;
                    }
                    Output::Event(Event::MediaData(data)) => {
                        if data.mid == video_mid && data.data.windows(IDR.len()).any(|w| w == IDR)
                        {
                            video_data.get_or_insert(data);
                        } else if data.mid == audio_mid {
                            audio_data.get_or_insert(data);
                        }
                    }
                    Output::Event(Event::ChannelOpen(id, label)) if !sent => {
                        assert_eq!(label, "ctrl");
                        let mut channel = client.channel(id).unwrap();
                        assert!(channel.write(false, b"hello").unwrap());
                        assert!(channel.write(true, &[1, 2, 3]).unwrap());
                        sent = true;
                    }
                    Output::Event(_) => {}
                }
            };
            if video_data.is_some() && !pli_sent {
                // Connecting asked for one keyframe; a PLI asks for another.
                timeout(Duration::from_secs(1), ctx.keyframes.notified())
                    .await
                    .expect("connecting did not ask for a keyframe");
                client
                    .writer(video_mid)
                    .unwrap()
                    .request_keyframe(None, KeyframeRequestKind::Pli)
                    .unwrap();
                pli_sent = true;
                continue;
            }
            if pli_seen && audio_data.is_some() && received.len() == 2 && !srflx.is_empty() {
                break;
            }
            tokio::select! {
                r = socket.recv_from(&mut buf) => {
                    let (n, source) = r.unwrap();
                    if let Ok(contents) = DatagramRecv::try_from(&buf[..n]) {
                        client
                            .handle_input(Input::Receive(
                                Instant::now(),
                                Receive { proto: Protocol::Udp, source, destination: local, contents },
                            ))
                            .unwrap();
                    }
                }
                _ = tokio::time::sleep_until(wake.into()) => {
                    client.handle_input(Input::Timeout(Instant::now())).unwrap();
                }
                Some(msg) = out_rx.recv() => match msg {
                    WsMsg::Ice(wire) => srflx.push(wire.candidate),
                    WsMsg::Error(e) => panic!("server reported: {e}"),
                    _ => {}
                },
                Some((_, payload)) = dc_rx.recv() => received.push(payload),
                _ = ctx.keyframes.notified(), if pli_sent && !pli_seen => pli_seen = true,
            }
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "timed out: video={} audio={} pli={pli_seen} dc={} srflx={srflx:?}",
            video_data.is_some(),
            audio_data.is_some(),
            received.len()
        )
    });
    writer.abort();

    // Media went out with the payload types negotiated for H264 (mode 1)
    // and Opus.
    let video_data = video_data.unwrap();
    assert_eq!(video_data.params.spec().codec, Codec::H264);
    assert_eq!(video_data.params.spec().format.packetization_mode, Some(1));
    assert_eq!(video_data.pt, video_data.params.pt());
    assert_eq!(audio_data.unwrap().params.spec().codec, Codec::Opus);

    // Data channel messages reached the session's callback, text and binary.
    assert!(matches!(&received[0], DataChannelPayload::Text(text) if text == "hello"));
    assert!(matches!(&received[1], DataChannelPayload::Binary(data) if data[..] == [1, 2, 3]));

    // The STUN server's answer became a trickled server-reflexive candidate.
    assert!(
        srflx
            .iter()
            .any(|c| c.contains("typ srflx") && c.contains("203.0.113.7 40000")),
        "{srflx:?}"
    );

    // The session's media, as an Offer starts it, with a stand-in pipeline.
    let pipeline = launch_pipeline("test", "fakesrc is-live=true ! fakesink", None).unwrap();
    pipeline.set_state(gst::State::Playing).unwrap();
    let media_stop = CancellationToken::new();
    let task_stop = media_stop.child_token();
    *ctx.runtime.write().await = Some(StreamRuntime {
        stream: GstStream {
            pipeline: pipeline.clone(),
            capsfilter: None,
            encoder: None,
            frame_counter: Arc::new(AtomicU64::new(0)),
            dropped_counter: Arc::new(AtomicU64::new(0)),
        },
        audio_stream: None,
        stop: media_stop.clone(),
        tasks: vec![tokio::spawn(async move { task_stop.cancelled().await })],
    });
    let (video, pc_id) = {
        let peer = ctx.peer.lock().await;
        let peer = peer.as_ref().unwrap();
        (peer.track(MediaKind::Video), peer.pc_id)
    };
    *ctx.track_slot.write().await = Some(video.clone());

    // The browser closes its peer connection: the peer's task ends and tells
    // the session, which stops the media.
    client.close().unwrap();
    let ended = timeout(WAIT, async {
        loop {
            let mut wake = Instant::now() + Duration::from_millis(50);
            while client.is_alive() {
                match client.poll_output() {
                    Ok(Output::Timeout(t)) => {
                        wake = t;
                        break;
                    }
                    Ok(Output::Transmit(t)) => {
                        let _ = socket.send_to(&t.contents, t.destination).await;
                    }
                    Ok(Output::Event(_)) => {}
                    Err(_) => break,
                }
            }
            tokio::select! {
                Some(id) = exits_rx.recv() => break id,
                r = socket.recv_from(&mut buf) => {
                    let (n, source) = r.unwrap();
                    if let Ok(contents) = DatagramRecv::try_from(&buf[..n]) && client.is_alive() {
                        let _ = client.handle_input(Input::Receive(
                            Instant::now(),
                            Receive { proto: Protocol::Udp, source, destination: local, contents },
                        ));
                    }
                }
                _ = tokio::time::sleep_until(wake.into()) => {
                    if client.is_alive() {
                        let _ = client.handle_input(Input::Timeout(Instant::now()));
                    }
                }
            }
        }
    })
    .await
    .expect("the session never heard that the peer ended");
    assert_eq!(ended, pc_id);
    handle_peer_exit(&ctx, ended).await;
    assert!(ctx.peer.lock().await.is_none());
    assert!(ctx.runtime.read().await.is_none());
    assert!(ctx.track_slot.read().await.is_none());
    assert!(media_stop.is_cancelled());
    assert!(pipeline_is_null(&pipeline));
    assert!(!video.write(&h264_frame, Duration::from_millis(33)));
    // A stale notice, for a peer already handled, changes nothing.
    handle_peer_exit(&ctx, ended).await;
    stun_server.abort();

    let mut events = Vec::new();
    while let Ok(ev) = ev_rx.try_recv() {
        events.push(ev);
    }
    let states: Vec<_> = events
        .iter()
        .filter_map(|ev| match ev {
            SessionEvent::PcState { state, .. } => Some(*state),
            _ => None,
        })
        .collect();
    // Losing ICE while closing may add Disconnected before Closed.
    assert_eq!(
        states[..2],
        [
            PeerConnectionState::Connecting,
            PeerConnectionState::Connected
        ],
        "{states:?}"
    );
    assert_eq!(
        states.last(),
        Some(&PeerConnectionState::Closed),
        "{states:?}"
    );
    assert!(events.iter().any(|ev| matches!(
        ev,
        SessionEvent::IceGatheringState {
            state: IceGatheringState::Complete,
            ..
        }
    )));
    assert!(
        events
            .iter()
            .any(|ev| matches!(ev, SessionEvent::DataChannelOpen { label, .. } if label == "ctrl"))
    );
    let closed = events
        .iter()
        .filter(|ev| matches!(ev, SessionEvent::PcClosed { pc_id: id, .. } if *id == pc_id))
        .count();
    assert_eq!(closed, 1);
}

#[test]
fn stun_urls_parse_to_host_and_port() {
    use super::parse_stun_url;
    let parsed = parse_stun_url;
    assert_eq!(
        parsed("stun:stun.l.google.com:19302"),
        Some(("stun.l.google.com".into(), 19302))
    );
    assert_eq!(
        parsed(" stun:example.org "),
        Some(("example.org".into(), 3478))
    );
    assert_eq!(
        parsed("stun:example.org:3479?transport=udp"),
        Some(("example.org".into(), 3479))
    );
    assert_eq!(
        parsed("stun:[2001:db8::1]:1234"),
        Some(("2001:db8::1".into(), 1234))
    );
    assert_eq!(
        parsed("stun:[2001:db8::1]"),
        Some(("2001:db8::1".into(), 3478))
    );
    for bad in [
        "stuns:example.org",
        "turn:example.org:3478",
        "stun:",
        "stun:example.org:http",
        "stun:example.org:70000",
        "stun:user@example.org",
        "stun:[2001:db8::1]1234",
        "example.org",
    ] {
        assert_eq!(parsed(bad), None, "{bad}");
    }
}

#[test]
fn stun_binding_responses_are_matched_and_decoded() {
    use super::*;
    let tx_id = [7u8; 12];
    let request = stun_binding_request(&tx_id);
    assert_eq!(request[..2], [0x00, 0x01]);
    assert_eq!(request[2..4], [0, 0]);
    assert_eq!(request[4..8], STUN_MAGIC_COOKIE.to_be_bytes());
    assert_eq!(request[8..], tx_id);

    let mapped: std::net::SocketAddrV4 = "198.51.100.9:61000".parse().unwrap();
    let response = stun_success(&tx_id, mapped);
    assert_eq!(
        parse_stun_binding_response(&response, &tx_id),
        Some(mapped.into())
    );
    // Another transaction, another message type, or a cut message: no match.
    assert_eq!(parse_stun_binding_response(&response, &[8u8; 12]), None);
    let mut error = response.clone();
    error[1] = 0x11;
    assert_eq!(parse_stun_binding_response(&error, &tx_id), None);
    assert_eq!(parse_stun_binding_response(&response[..24], &tx_id), None);
    assert_eq!(parse_stun_binding_response(&request, &tx_id), None);

    // The plain MAPPED-ADDRESS, after an unknown attribute with padding.
    let mut plain = vec![0x01, 0x01, 0, 20];
    plain.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    plain.extend_from_slice(&tx_id);
    plain.extend_from_slice(&[0x80, 0x22, 0, 1, b'x', 0, 0, 0]);
    plain.extend_from_slice(&[0x00, 0x01, 0, 8, 0, 0x01, 0xee, 0x48, 198, 51, 100, 9]);
    assert_eq!(
        parse_stun_binding_response(&plain, &tx_id),
        Some("198.51.100.9:61000".parse().unwrap())
    );

    // XOR-MAPPED-ADDRESS for IPv6 masks with the cookie and transaction id.
    let v6: SocketAddr = "[2001:db8::42]:5000".parse().unwrap();
    let SocketAddr::V6(addr) = v6 else {
        unreachable!()
    };
    let mut mask = STUN_MAGIC_COOKIE.to_be_bytes().to_vec();
    mask.extend_from_slice(&tx_id);
    let mut value = vec![0, 0x02];
    value.extend(
        addr.port()
            .to_be_bytes()
            .iter()
            .zip(&mask)
            .map(|(b, m)| b ^ m),
    );
    value.extend(addr.ip().octets().iter().zip(&mask).map(|(b, m)| b ^ m));
    assert_eq!(stun_address(&value, Some(&tx_id)), Some(v6));
    assert_eq!(stun_address(&[0, 0x03, 0, 0], None), None);
    assert_eq!(stun_address(&[0, 0x01, 0], None), None);
}

#[test]
fn remote_candidates_skip_markers_and_mdns_names() {
    use super::parse_remote_candidate;
    let host = "candidate:1 1 udp 2130706431 192.0.2.1 9 typ host";
    assert!(parse_remote_candidate(host).unwrap().is_some());
    assert!(
        parse_remote_candidate(&format!("a={host}"))
            .unwrap()
            .is_some()
    );
    assert!(parse_remote_candidate("").unwrap().is_none());
    assert!(
        parse_remote_candidate("candidate:1 1 udp 2130706431 0b7e1c3d.local 9 typ host")
            .unwrap()
            .is_none()
    );
    assert!(parse_remote_candidate("candidate:garbage").is_err());
}

#[test]
fn raw_frame_queue_drops_old_frames_when_encoder_stalls() {
    use super::*;
    gst::init().unwrap();
    let source = gst_app::AppSrc::builder().build();
    configure_raw_source(&source).unwrap();
    for _ in 0..100 {
        source
            .push_buffer(gst::Buffer::with_size(1280 * 720 * 3 / 2).unwrap())
            .unwrap();
    }
    assert!(source.property::<u64>("current-level-buffers") <= 2);
    assert!(source.property::<u64>("current-level-bytes") <= 2 * 1280 * 720 * 3 / 2);
}

#[test]
fn captured_frames_keep_source_caps_while_output_is_scaled() {
    use super::*;
    gst::init().unwrap();
    let pipeline = gst::parse::launch("appsrc name=src format=time ! videoconvert ! videoscale ! video/x-raw,format=NV12,width=640,height=360 ! appsink name=sink sync=false").unwrap().downcast::<gst::Pipeline>().unwrap();
    let source = pipeline
        .by_name("src")
        .unwrap()
        .downcast::<gst_app::AppSrc>()
        .unwrap();
    let sink = pipeline
        .by_name("sink")
        .unwrap()
        .downcast::<gst_app::AppSink>()
        .unwrap();
    configure_raw_source(&source).unwrap();
    pipeline.set_state(gst::State::Playing).unwrap();
    let frame = CapturedFrame {
        data: Bytes::from(vec![0; 1280 * 720 * 3 / 2]),
        caps: gst::Caps::builder("video/x-raw")
            .field("format", "NV12")
            .field("width", 1280_i32)
            .field("height", 720_i32)
            .field("framerate", gst::Fraction::new(30, 1))
            .build(),
        dur: Duration::from_millis(33),
    };
    push_captured_frame(&source, &frame, &mut 0).unwrap();
    source.end_of_stream().unwrap();
    let sample = sink.try_pull_sample(gst::ClockTime::from_seconds(3));
    pipeline.set_state(gst::State::Null).unwrap();
    let sample = sample.expect("scaled frame");
    let info = gst_video::VideoInfo::from_caps(sample.caps().unwrap()).unwrap();
    assert_eq!((info.width(), info.height()), (640, 360));
    assert_eq!(source.caps().unwrap(), frame.caps);
    assert_eq!(sample.buffer().unwrap().size(), 640 * 360 * 3 / 2);
}

#[tokio::test(flavor = "current_thread")]
async fn http_responses_work_on_current_thread_runtime() {
    use super::*;
    use crate::network::http::h1_session_async::H1SessionAsync;
    use tokio::io::AsyncReadExt;
    for (index, is_ws, expected) in [
        (Some(Bytes::from_static(b"index")), false, "200 OK"),
        (None, false, "404 Not Found"),
        (None, true, "401 Unauthorized"),
    ] {
        let server = Server::new(
            ServerConfig {
                auth_token: Some("secret".into()),
                ..Default::default()
            },
            StreamCtrl::default(),
            index,
            None,
        );
        let (mut io, mut client) = tokio::io::duplex(4096);
        let mut session = H1SessionAsync::new(
            "127.0.0.1".parse().unwrap(),
            &mut io,
            (http::Method::GET, http::Version::HTTP_11),
            "/".parse().unwrap(),
            (http::HeaderMap::new(), Bytes::new()),
            false,
            is_ws,
        );
        server.call(&mut session).await.unwrap();
        drop(session);
        drop(io);
        let mut response = String::new();
        client.read_to_string(&mut response).await.unwrap();
        assert!(
            response.starts_with(&format!("HTTP/1.1 {expected}\r\n")),
            "{response}"
        );
    }
}

#[tokio::test(flavor = "current_thread")]
async fn fragmented_signaling_cannot_exceed_message_limit() {
    use super::*;
    use crate::network::http::h1_session_async::H1SessionAsync;
    let server = Server::new(
        ServerConfig {
            max_message_size: 4,
            max_message_fragments: 2,
            auth_token: Some("secret".into()),
            ..Default::default()
        },
        StreamCtrl::default(),
        None,
        None,
    );
    let (mut io, _client) = tokio::io::duplex(4096);
    let mut headers = http::HeaderMap::new();
    headers.insert(
        "sec-websocket-key",
        http::HeaderValue::from_static("dGhlIHNhbXBsZSBub25jZQ=="),
    );
    let mut session = H1SessionAsync::new(
        "127.0.0.1".parse().unwrap(),
        &mut io,
        (http::Method::GET, http::Version::HTTP_11),
        "/?token=secret".parse().unwrap(),
        (headers, Bytes::new()),
        true,
        true,
    );
    // Two individually valid masked frames whose combined payload exceeds four bytes.
    session.ws_seed(&[
        0x01, 0x83, 0, 0, 0, 0, b'a', b'b', b'c', 0x80, 0x82, 0, 0, 0, 0, b'd', b'e',
    ]);
    let error = tokio::time::timeout(Duration::from_secs(2), server.call(&mut session))
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
}

#[test]
fn query_token_is_percent_decoded() {
    use super::percent_decode;

    assert_eq!(
        percent_decode("ab%2Bc%2Fd%3D%3D").as_deref(),
        Some("ab+c/d==")
    );
    assert_eq!(
        percent_decode("plain+token").as_deref(),
        Some("plain+token")
    );
    assert_eq!(percent_decode("bad%2"), None);
    assert_eq!(percent_decode("bad%+1"), None);
    assert_eq!(percent_decode("%ff"), None);
}

#[test]
fn full_outbox_cancels_the_session_instead_of_waiting() {
    use super::*;
    let (outbox, mut rx) = Outbox::new(2);
    assert!(outbox.send(WsMsg::Info("1".into())));
    assert!(outbox.send(WsMsg::Info("2".into())));
    assert!(!outbox.overflow().is_cancelled());
    // A third message neither waits nor fits: the session is cancelled.
    assert!(!outbox.send(WsMsg::Info("3".into())));
    assert!(outbox.overflow().is_cancelled());
    assert!(rx.try_recv().is_ok());
}

/// Each Ctrl below changes the size, so the session answers it with two
/// messages. With the old bounded queue that the handlers awaited, the
/// session filled its own queue and hung; now output is drained first.
#[tokio::test(flavor = "current_thread")]
async fn flooding_client_cannot_stall_the_session() {
    use super::*;
    use crate::network::http::h1_session_async::H1SessionAsync;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let server = Server::new(ServerConfig::default(), StreamCtrl::default(), None, None);
    let (mut io, mut client) = tokio::io::duplex(8 << 20);
    let mut input = Vec::new();
    for i in 0..2000 {
        let width = if i % 2 == 0 { 640 } else { 800 };
        let ctrl = format!(
            r#"{{"type":"Ctrl","data":{{"width":{width},"height":480,"fps":30,"bitrate_kbps":1000}}}}"#
        );
        input.extend(client_frame(0x1, ctrl.as_bytes()));
    }
    input.extend(client_frame(0x8, &1000_u16.to_be_bytes()));
    client.write_all(&input).await.unwrap();

    let mut headers = http::HeaderMap::new();
    headers.insert(
        "sec-websocket-key",
        http::HeaderValue::from_static("dGhlIHNhbXBsZSBub25jZQ=="),
    );
    let mut session = H1SessionAsync::new(
        "127.0.0.1".parse().unwrap(),
        &mut io,
        (http::Method::GET, http::Version::HTTP_11),
        "/".parse().unwrap(),
        (headers, Bytes::new()),
        true,
        true,
    );
    tokio::time::timeout(Duration::from_secs(20), server.call(&mut session))
        .await
        .expect("the session stalled")
        .unwrap();
    drop(session);
    drop(io);
    let mut output = Vec::new();
    client.read_to_end(&mut output).await.unwrap();
    let output = String::from_utf8_lossy(&output);
    assert_eq!(output.matches("Cannot restart").count(), 2000);
}

#[tokio::test(flavor = "current_thread")]
async fn remote_ice_candidates_are_capped_per_peer() {
    use super::*;
    let (ctx, mut out_rx, _exits) = session_ctx(None);
    let ice = serde_json::to_string(&WsMsg::Ice(IceCandidateWire {
        candidate: "candidate:1 1 udp 2130706431 192.0.2.1 9 typ host".into(),
        sdp_mid: Some("0".into()),
        sdp_mline_index: Some(0),
        username_fragment: None,
    }))
    .unwrap();
    for _ in 0..MAX_REMOTE_CANDIDATES + 3 {
        handle_ws_json(ctx.clone(), &ice).await.unwrap();
    }
    let mut capped = 0;
    while let Ok(msg) = out_rx.try_recv() {
        if matches!(&msg, WsMsg::Error(e) if e.starts_with("too many ICE candidates")) {
            capped += 1;
        }
    }
    assert_eq!(capped, 3);
}

#[test]
fn client_ctrl_is_limited_to_what_encoders_accept() {
    use super::*;
    let wild = StreamCtrl {
        width: 1281,
        height: -7,
        fps: 10_000,
        bitrate_kbps: i32::MAX,
    }
    .sanitized();
    assert_eq!(
        (wild.width, wild.height, wild.fps, wild.bitrate_kbps),
        (1280, 64, 120, 100_000)
    );
    let tiny = StreamCtrl {
        width: i32::MAX,
        height: 1,
        fps: 0,
        bitrate_kbps: -1,
    }
    .sanitized();
    assert_eq!(
        (tiny.width, tiny.height, tiny.fps, tiny.bitrate_kbps),
        (4096, 64, 1, 300)
    );
    let sane = StreamCtrl::default();
    let kept = sane.sanitized();
    assert_eq!(
        (kept.width, kept.height, kept.fps, kept.bitrate_kbps),
        (sane.width, sane.height, sane.fps, sane.bitrate_kbps)
    );
}

#[test]
fn property_setters_clamp_and_never_panic() {
    use super::*;
    gst::init().unwrap();
    let src = gst_app::AppSrc::builder().build();
    let el = src.upcast_ref::<gst::Element>();
    // guint 0..=100
    set_prop_int(el, "min-percent", 1000);
    assert_eq!(el.property::<u32>("min-percent"), 100);
    // gint64 -1..=i64::MAX
    set_prop_int(el, "min-latency", u64::MAX);
    assert_eq!(el.property::<i64>("min-latency"), i64::MAX);
    // read-only and missing properties are skipped
    set_prop_int(el, "current-level-buffers", 5);
    set_prop_int(el, "no-such-property", 5);
    // unparsable strings are skipped; valid ones apply
    set_prop_from_str(el, "stream-type", "not-a-stream-type");
    set_prop_from_str(el, "is-live", "true");
    assert!(el.property::<bool>("is-live"));
    assert_eq!(clamp_to(5, 10, 1), None);
}

#[test]
fn out_of_range_ctrl_reaches_the_encoder_clamped() {
    use super::*;
    gst::init().unwrap();
    let Ok((stream, _, _)) = build_encoder_pipeline_h264_from_appsrc(&StreamCtrl::default()) else {
        return; // no H264 encoder on this host
    };
    let wild = StreamCtrl {
        width: 99_999,
        height: 3,
        fps: -4,
        bitrate_kbps: i32::MAX,
    };
    apply_ctrl(&stream, &wild).unwrap();
    let encoder = stream.encoder.as_ref().unwrap();
    if encoder.find_property("bitrate").is_some() {
        let bitrate = encoder.property_value("bitrate");
        let kbps = bitrate
            .get::<u32>()
            .map(u64::from)
            .or_else(|_| bitrate.get::<i32>().map(|v| v as u64))
            .unwrap();
        assert_eq!(kbps, 100_000);
    }
}

#[test]
fn vtenc_takes_kbps_and_a_nanosecond_keyframe_interval() {
    use super::*;
    gst::init().unwrap();
    if !(cfg!(target_os = "macos") && gst_has_element("vtenc_h264")) {
        return;
    }
    let ctrl = StreamCtrl {
        fps: 30,
        bitrate_kbps: 2500,
        ..Default::default()
    };
    let (stream, _, _) = build_encoder_pipeline_h264_from_appsrc(&ctrl).unwrap();
    let encoder = stream.encoder.as_ref().unwrap();
    assert_eq!(encoder.property::<u32>("bitrate"), 2500);
    assert_eq!(encoder.property::<i32>("max-keyframe-interval"), 30);
    assert_eq!(
        encoder.property::<u64>("max-keyframe-interval-duration"),
        2_000_000_000
    );
}

#[test]
fn pipeline_errors_do_not_reveal_the_stream_key() {
    use super::*;
    gst::init().unwrap();
    let key = "sk_live_0123456789";
    let desc = format!(r#"fakesrc ! no_such_element location="rtmp://ingest/app/{key}""#);
    let error = launch_pipeline("RTMP", &desc, Some(key)).unwrap_err();
    assert!(!error.to_string().contains(key), "{error}");
    let desc = format!(r#"fakesrc ! fakesink sync="{key}""#);
    if let Err(error) = launch_pipeline("RTMP", &desc, Some(key)) {
        assert!(!error.to_string().contains(key), "{error}");
    }
    assert_eq!(
        redact(
            &format!("could not open rtmp://h/app/{key} live=1"),
            Some(key)
        ),
        "could not open rtmp://h/app/<redacted> live=1"
    );
    assert_eq!(redact("text", Some("")), "text");

    let rtmp = RtmpBroadcaster {
        ingest_url: format!("rtmp://ingest/app/{key}"),
        stream_key: key.into(),
        bitrate_kbps: None,
        gop_seconds: None,
    };
    let debug = format!("{rtmp:?}");
    assert!(!debug.contains(key), "{debug}");
    assert!(debug.contains("rtmp://ingest/app/<redacted>"), "{debug}");
}

/// Collects the text of every tracing event while it is the subscriber.
struct CapturedLogs(std::sync::Arc<std::sync::Mutex<Vec<String>>>);

impl tracing::Subscriber for CapturedLogs {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        struct Text<'a>(&'a mut String);
        impl tracing::field::Visit for Text<'_> {
            fn record_debug(&mut self, _: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                self.0.push_str(&format!("{value:?} "));
            }
        }
        let mut text = String::new();
        event.record(&mut Text(&mut text));
        self.0.lock().unwrap().push(text);
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

#[test]
fn stopping_a_failed_rtmp_pipeline_does_not_log_the_stream_key() {
    use super::*;
    gst::init().unwrap();
    let key = "sk_live_0123456789";
    let pipeline = launch_pipeline("test", "fakesrc is-live=true ! fakesink", None).unwrap();
    pipeline.set_state(gst::State::Playing).unwrap();
    // rtmpsink's connect error quotes its location, key included.
    let error = gst::message::Error::builder(
        gst::ResourceError::OpenWrite,
        &format!("Could not open resource rtmp://ingest/app/{key} for writing."),
    )
    .debug(&format!("location=rtmp://ingest/app/{key}"))
    .src(&pipeline)
    .build();
    pipeline.post_message(error).unwrap();

    let logs = Arc::new(std::sync::Mutex::new(Vec::new()));
    tracing::subscriber::with_default(CapturedLogs(logs.clone()), || {
        gst_stop_pipeline_graceful(&pipeline, 1000, Some(key));
    });
    assert!(pipeline_is_null(&pipeline));
    let logs = logs.lock().unwrap();
    assert!(
        logs.iter()
            .any(|l| l.contains("rtmp://ingest/app/<redacted>")),
        "{logs:?}"
    );
    assert!(logs.iter().all(|l| !l.contains(key)), "{logs:?}");
}

#[tokio::test(flavor = "current_thread")]
async fn client_fps_is_capped_at_the_capture_rate() {
    use super::*;
    let (mut ctx, _out_rx, _exits) = session_ctx(None);
    ctx.capture_fps = 30;
    let ctrl =
        r#"{"type":"Ctrl","data":{"width":1280,"height":720,"fps":120,"bitrate_kbps":2000}}"#;
    handle_ws_json(ctx.clone(), ctrl).await.unwrap();
    assert_eq!(ctx.ctrl_state.read().await.fps, 30);
    let ctrl = |fps| StreamCtrl {
        fps,
        ..Default::default()
    };
    assert_eq!(ctrl(24).for_capture(30).fps, 24);
    assert_eq!(ctrl(0).for_capture(0).fps, 1);
}

/// When a shard stops, its runtime drops the sessions' tasks without running
/// their cleanup. The last slot dropped still stops the capture.
#[test]
fn last_session_out_stops_capture_even_when_its_task_is_dropped() {
    use super::*;
    gst::init().unwrap();
    let counter: &'static AtomicU64 = Box::leak(Box::new(AtomicU64::new(0)));
    let hubs: &'static HubSlot = Box::leak(Box::new(RwLock::new(None)));
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let hub_on = |rt: &tokio::runtime::Runtime, pipeline: &gst::Pipeline| {
        let _entered = rt.enter();
        let stop = CancellationToken::new();
        let watch = stop.child_token();
        CaptureHub {
            id: 0,
            pipeline: pipeline.clone(),
            stop,
            bus_handle: tokio::spawn(async move { watch.cancelled().await }),
            tx: broadcast::channel(1).0,
        }
    };
    let pipeline = launch_pipeline("test", "fakesrc is-live=true ! fakesink", None).unwrap();
    pipeline.set_state(gst::State::Playing).unwrap();
    let hub = hub_on(&rt, &pipeline);
    let stop = hub.stop.clone();
    assert!(hub.is_running());
    *hubs.try_write().unwrap() = Some(Arc::new(hub));

    let outside = SessionSlot::reserve(counter, hubs, 0).unwrap();
    let local = tokio::task::LocalSet::new();
    for _ in 0..2 {
        let slot = SessionSlot::reserve(counter, hubs, 0).unwrap();
        local.spawn_local(async move {
            let _slot = slot;
            std::future::pending::<()>().await
        });
    }
    rt.block_on(local.run_until(tokio::task::yield_now()));
    assert_eq!(counter.load(Ordering::SeqCst), 3);

    // The shard stops with two sessions unfinished; one session remains.
    drop(local);
    assert_eq!(counter.load(Ordering::SeqCst), 1);
    assert!(hubs.try_read().unwrap().is_some());
    assert!(!stop.is_cancelled());

    // The last one leaves: the hub stops and capture goes NULL.
    drop(outside);
    assert_eq!(counter.load(Ordering::SeqCst), 0);
    assert!(hubs.try_read().unwrap().is_none());
    assert!(stop.is_cancelled());
    let deadline = Instant::now() + Duration::from_secs(5);
    while !pipeline_is_null(&pipeline) {
        assert!(Instant::now() < deadline, "capture is still running");
        std::thread::sleep(Duration::from_millis(10));
    }

    // A hub whose runtime is gone counts as stopped, so it is replaced.
    let old = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let stale = hub_on(&old, &pipeline);
    drop(old);
    assert!(!stale.is_running());
}

#[test]
fn rtmp_runs_as_its_own_pipeline() {
    use super::*;
    gst::init().unwrap();
    let rtmp = RtmpBroadcaster {
        ingest_url: "rtmp://127.0.0.1:1/live".into(),
        stream_key: "key".into(),
        bitrate_kbps: Some(2500),
        gop_seconds: Some(2),
    };
    // Parses into a separate pipeline fed by `rawsrc`, or is disabled when
    // this host lacks an RTMP element.
    if let Some((pipeline, appsrc)) = build_rtmp_pipeline(&rtmp, 30).unwrap() {
        assert!(pipeline.by_name("rawsrc").is_some());
        assert!(appsrc.is_live());
    }
    // A key that could alter the description disables RTMP.
    let unsafe_key = RtmpBroadcaster {
        stream_key: "key\" ! filesink location=/tmp/x".into(),
        ..rtmp
    };
    assert!(build_rtmp_pipeline(&unsafe_key, 30).unwrap().is_none());
}

#[test]
fn session_slots_never_exceed_the_limit() {
    use super::*;
    let counter = Arc::new(AtomicU64::new(0));
    let threads: Vec<_> = (0..16)
        .map(|_| {
            let counter = counter.clone();
            std::thread::spawn(move || (0..100).filter(|_| try_reserve(&counter, 5)).count())
        })
        .collect();
    let taken: usize = threads.into_iter().map(|t| t.join().unwrap()).sum();
    assert_eq!(taken, 5);
    assert_eq!(counter.load(Ordering::SeqCst), 5);
    // zero means unlimited
    assert!(try_reserve(&counter, 0));
}

#[test]
fn rtp_clock_preserves_fractional_ticks_across_frames() {
    use super::{Duration, Frequency, MediaOut, MediaTime};

    let mut video = MediaOut::default();
    let clock = Frequency::NINETY_KHZ;
    let frame = Duration::from_nanos(16_666_666);
    for i in 0..=3600 {
        assert_eq!(video.advance(frame, clock), MediaTime::new(i * 1500, clock));
    }

    let mut audio = MediaOut::default();
    let clock = Frequency::FORTY_EIGHT_KHZ;
    for i in 0..=50 {
        assert_eq!(
            audio.advance(Duration::from_millis(20), clock),
            MediaTime::new(i * 960, clock)
        );
    }
}
