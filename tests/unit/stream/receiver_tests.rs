use super::*;

#[test]
#[ignore = "requires an external video sender"]
fn test_receiver() {
    let config: Config = Config {
        host: "127.0.0.1".to_string(),
        port: 5004,
        codec: Codec::H264,
        protocol: Protocol::UDP,
        latency_ms: 50,
    };

    let stop_flag = Arc::new(Mutex::new(false));
    let stop_flag_thread = Arc::clone(&stop_flag);
    std::thread::spawn(move || {
        let receiver = Receiver::new(config).unwrap();
        receiver
            .run(stop_flag_thread, move |data, width, height| {
                info!(
                    "Received frame of size: {}x{} with len:{}",
                    width,
                    height,
                    data.len()
                );
            })
            .unwrap();
    });

    std::thread::sleep(std::time::Duration::from_secs(10));
    {
        let mut flag = stop_flag.lock().unwrap();
        *flag = true; // Trigger graceful shutdown
    }
    std::thread::sleep(std::time::Duration::from_secs(2));
}

#[test]
fn stop_flag_wakes_a_receiver_with_an_idle_bus() {
    gst::init().unwrap();
    let bus = gst::Bus::new();
    let stop = Arc::new(Mutex::new(false));
    let worker_stop = stop.clone();
    let worker_bus = bus.clone();
    let (tx, rx) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || {
        tx.send(wait_for_shutdown(&worker_bus, &worker_stop))
            .unwrap();
    });
    std::thread::sleep(std::time::Duration::from_millis(100));
    *stop.lock().unwrap() = true;
    let result = rx.recv_timeout(std::time::Duration::from_secs(1));
    // Also clean up the worker if the regression returns.
    bus.post(gst::message::Eos::new()).unwrap();
    worker.join().unwrap();
    result
        .expect("idle receiver must observe stop flag")
        .unwrap();
}

fn udp_config(host: &str, codec: Codec) -> Config {
    Config {
        host: host.to_string(),
        port: 5004,
        codec,
        protocol: Protocol::UDP,
        latency_ms: 80,
    }
}

#[test]
fn udp_pipeline_listens_on_every_interface_and_uses_the_latency() {
    // A unicast host (as configs naming the sender have) is not bound: the
    // receiver listens on every interface, as it always did.
    for host in ["127.0.0.1", "192.0.2.7", "", "sender.example", "::1"] {
        let desc = Receiver::pipeline_description(&udp_config(host, Codec::H264)).unwrap();
        assert!(desc.starts_with("udpsrc port=5004 "), "{host}: {desc}");
    }
    let desc = Receiver::pipeline_description(&udp_config("127.0.0.1", Codec::H264)).unwrap();
    assert!(desc.contains("rtpjitterbuffer latency=80 !"), "{desc}");
    // The depayloader only accepts caps that name the encoding.
    assert!(desc.contains("encoding-name=H264"), "{desc}");
    // Frames reach the callback in one fixed format.
    assert!(
        desc.contains("videoconvert ! video/x-raw,format=RGBA"),
        "{desc}"
    );
    let desc = Receiver::pipeline_description(&udp_config("::1", Codec::AV1)).unwrap();
    assert!(desc.contains("encoding-name=AV1"), "{desc}");
}

#[test]
fn udp_pipeline_joins_a_multicast_group() {
    let desc = Receiver::pipeline_description(&udp_config("239.1.2.3", Codec::H264)).unwrap();
    assert!(
        desc.starts_with("udpsrc address=239.1.2.3 auto-multicast=true port=5004 "),
        "{desc}"
    );
    let desc = Receiver::pipeline_description(&udp_config("[ff02::1]", Codec::H264)).unwrap();
    assert!(
        desc.starts_with("udpsrc address=ff02::1 auto-multicast=true port=5004 "),
        "{desc}"
    );
    let desc = Receiver::pipeline_description(&udp_config("::", Codec::H264)).unwrap();
    assert!(desc.starts_with("udpsrc address=:: "), "{desc}");
}

#[test]
fn zero_udp_latency_keeps_the_jitter_buffer_default() {
    let config = Config {
        latency_ms: 0,
        ..udp_config("", Codec::H264)
    };
    let desc = Receiver::pipeline_description(&config).unwrap();
    assert!(desc.contains("rtpjitterbuffer ! "), "{desc}");
    assert!(!desc.contains("latency="), "{desc}");
}

#[test]
fn srt_pipeline_requires_a_valid_host() {
    let srt = |host: &str| Config {
        protocol: Protocol::SRT,
        ..udp_config(host, Codec::H264)
    };
    let desc = Receiver::pipeline_description(&srt("192.0.2.7")).unwrap();
    assert!(
        desc.starts_with("srtsrc uri=\"srt://192.0.2.7:5004?mode=caller&latency=80\""),
        "{desc}"
    );
    assert!(Receiver::pipeline_description(&srt("a b")).is_err());
    assert!(Receiver::pipeline_description(&srt("")).is_err());
}

#[test]
fn receiver_pipelines_parse() {
    gst::init().unwrap();
    for codec in [Codec::H264, Codec::AV1] {
        let receiver = Receiver {
            config: udp_config("127.0.0.1", codec),
        };
        // Missing decoder plugins fail the parse; the description itself must not.
        if let Err(e) = receiver.build_pipeline() {
            assert!(e.to_string().contains("no element"), "{e}");
        }
    }
}

#[test]
fn padded_rows_are_packed_for_the_callback() {
    let mut scratch = Vec::new();
    // 3 pixels wide (12 bytes per row), rows padded to 16 bytes.
    let mut plane = Vec::new();
    for row in 0..2u8 {
        plane.extend(std::iter::repeat_n(row + 1, 12));
        plane.extend([0xee; 4]);
    }
    let packed = packed_rows(&plane, 16, 12, 2, &mut scratch).unwrap();
    assert_eq!(packed.len(), 24);
    assert!(packed[..12].iter().all(|b| *b == 1));
    assert!(packed[12..].iter().all(|b| *b == 2));
    // Unpadded rows pass through without a copy.
    let tight = vec![5u8; 24];
    let passed = packed_rows(&tight, 12, 12, 2, &mut scratch).unwrap();
    assert_eq!(passed.as_ptr(), tight.as_ptr());
    // A short plane, or a stride shorter than a row, is refused.
    assert!(packed_rows(&plane[..20], 16, 12, 2, &mut scratch).is_none());
    assert!(packed_rows(&plane, 8, 12, 2, &mut scratch).is_none());
}

/// Decodes a real stream through the receiver's tail and checks the frame
/// layout the callback is promised, with a width whose rows GStreamer pads
/// in planar formats.
#[test]
fn decoded_frames_are_tightly_packed_rgba() {
    gst::init().unwrap();
    let Ok(pipeline) = gst::parse::launch(
        "videotestsrc num-buffers=1 ! video/x-raw,format=I420,width=34,height=6 ! \
         videoconvert ! video/x-raw,format=RGBA ! appsink name=appsink sync=false",
    ) else {
        return;
    };
    let pipeline = pipeline.downcast::<gst::Pipeline>().unwrap();
    let sink = pipeline
        .by_name("appsink")
        .unwrap()
        .downcast::<AppSink>()
        .unwrap();
    pipeline.set_state(gst::State::Playing).unwrap();
    let sample = sink.try_pull_sample(gst::ClockTime::from_seconds(3));
    pipeline.set_state(gst::State::Null).unwrap();
    let sample = sample.expect("frame");
    let info = VideoInfo::from_caps(sample.caps().unwrap()).unwrap();
    let frame = VideoFrameRef::from_buffer_ref_readable(sample.buffer().unwrap(), &info).unwrap();
    let stride = frame.plane_stride()[0] as usize;
    let mut scratch = Vec::new();
    let data = packed_rows(
        frame.plane_data(0).unwrap(),
        stride,
        34 * BYTES_PER_PIXEL,
        6,
        &mut scratch,
    )
    .unwrap();
    assert_eq!(data.len(), 34 * 6 * BYTES_PER_PIXEL);
}
