use super::*;
use crate::stream::control::{Command, ControlHandle};
use std::thread;
use std::time::Duration;

/*
   Reciver GStreamer pipeline for testing:
   x264-UDP:
   gst-launch-1.0 -v udpsrc port=5004 caps="application/x-rtp, media=video, encoding-name=H264, payload=96, clock-rate=90000" ! rtpjitterbuffer ! rtph264depay ! avdec_h264 ! fpsdisplaysink video-sink=autovideosink text-overlay=true sync=false

   x264-SRT:
   gst-launch-1.0 -v srtsrc uri="srt://127.0.0.1:5004?mode=caller&latency=50" ! tsdemux ! h264parse ! avdec_h264 ! fpsdisplaysink video-sink=autovideosink text-overlay=true sync=false

   av1-UDP:
   gst-launch-1.0 -v udpsrc port=5004 caps="application/x-rtp, media=video, encoding-name=AV1, payload=96, clock-rate=90000" ! rtpjitterbuffer ! rtpav1depay ! av1parse ! dav1ddec ! fpsdisplaysink video-sink=autovideosink text-overlay=true sync=false

   av1-SRT:
   gst-launch-1.0 -v srtsrc uri="srt://127.0.0.1:5004?mode=caller&latency=50" ! matroskademux ! av1parse ! dav1ddec ! fpsdisplaysink video-sink=autovideosink text-overlay=true sync=false
*/
#[test]
#[ignore = "requires interactive screen capture"]
fn test_sender() {
    gst::init().unwrap();

    let control = ControlHandle::new();
    let config = Config {
        host: "127.0.0.1".to_string(),
        port: 5004,
        width: 640,
        height: 480,
        bitrate: 1000,
        fps: 30,
        ping: 1,
        codec: Codec::H264,
        protocol: Protocol::UDP,
    };

    let mut sender = Sender::new(config, control.clone()).expect("could not create stream object");
    let handle = thread::spawn(move || {
        let _ = sender.run();
    });

    // Let the stream run
    thread::sleep(Duration::from_secs(20));

    control.send(vec![
        Command::SetBitrate(4000),
        Command::SetFps(60),
        Command::SetResolution(1920, 1080),
    ]);
    info!("Sent control commands to change bitrate, fps, and resolution");

    // Let it run for another 10 seconds
    thread::sleep(Duration::from_secs(20));

    control.send(vec![Command::Stop]);
    info!("Sent stop command to the streamer");
    // Wait for the streamer to finish
    thread::sleep(Duration::from_secs(3));
    handle.join().unwrap();
}

#[test]
fn restarted_sender_observes_replacement_pipeline_eos() {
    gst::init().unwrap();
    let control = ControlHandle::new();
    let sender = Sender::new(
        Config {
            host: "127.0.0.1".into(),
            port: 5004,
            width: 640,
            height: 480,
            bitrate: 1000,
            fps: 30,
            ping: 1,
            codec: Codec::H264,
            protocol: Protocol::UDP,
        },
        control.clone(),
    )
    .unwrap();
    control.send(vec![Command::SetResolution(1280, 720)]);
    let (tx, rx) = std::sync::mpsc::channel();
    let handle = thread::spawn(move || {
        let mut builds = 0;
        let result = sender.run_with_builder(|| {
            builds += 1;
            if builds == 1 {
                return Ok(gst::Pipeline::new());
            }
            Ok(gst::parse::launch("fakesrc num-buffers=1 ! fakesink")
                .unwrap()
                .downcast::<gst::Pipeline>()
                .unwrap())
        });
        tx.send(result).unwrap();
    });
    let result = rx.recv_timeout(Duration::from_secs(3));
    control.send(vec![Command::Stop]);
    handle.join().unwrap();
    result
        .expect("replacement EOS must end the sender")
        .unwrap();
}

#[test]
fn host_validation_rejects_url_rewriting_and_brackets_ipv6() {
    use crate::stream::validated_host;
    assert_eq!(validated_host("127.0.0.1").as_deref(), Some("127.0.0.1"));
    assert_eq!(
        validated_host("example.com").as_deref(),
        Some("example.com")
    );
    assert_eq!(validated_host("::1").as_deref(), Some("[::1]"));
    assert_eq!(validated_host("[::1]").as_deref(), Some("[::1]"));
    for bad in [
        "evil.example:7001?mode=caller#",
        "a?b",
        "a&b",
        "a#b",
        "u@h",
        "a/b",
        "a b",
        "",
        "-a.com",
        "a..com",
    ] {
        assert!(validated_host(bad).is_none(), "{bad}");
    }
}

#[test]
fn sink_uses_validated_host() {
    let mut cfg = Config {
        host: "::1".to_string(),
        port: 5004,
        width: 640,
        height: 480,
        bitrate: 1000,
        fps: 30,
        ping: 10,
        codec: Codec::H264,
        protocol: Protocol::SRT,
    };
    assert!(
        Sender::build_sink(&cfg)
            .unwrap()
            .contains("srt://[::1]:5004?")
    );
    cfg.protocol = Protocol::UDP;
    assert!(Sender::build_sink(&cfg).unwrap().contains("host=::1 port"));
    cfg.host = "x:1?mode=caller#".to_string();
    assert!(Sender::build_sink(&cfg).is_err());
}

fn test_config(codec: Codec) -> Config {
    Config {
        host: "127.0.0.1".into(),
        port: 5004,
        width: 640,
        height: 480,
        bitrate: 1000,
        fps: 30,
        ping: 1,
        codec,
        protocol: Protocol::UDP,
    }
}

fn eos_pipeline() -> gst::Pipeline {
    gst::parse::launch("fakesrc num-buffers=1 ! fakesink")
        .unwrap()
        .downcast::<gst::Pipeline>()
        .unwrap()
}

/// Runs `sender` with a builder whose `n`th build (from 1) is `pick(n)`, and
/// returns the result and the number of builds. A test pipeline that ends
/// with EOS ends the run.
fn run_counting(
    sender: Sender,
    pick: impl Fn(usize) -> std::io::Result<gst::Pipeline> + Send + 'static,
) -> (std::io::Result<()>, usize) {
    let (tx, rx) = std::sync::mpsc::channel();
    let handle = thread::spawn(move || {
        let mut builds = 0;
        let result = sender.run_with_builder(|| {
            builds += 1;
            pick(builds)
        });
        tx.send((result, builds)).unwrap();
    });
    let outcome = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("the sender did not end");
    handle.join().unwrap();
    outcome
}

#[test]
fn invalid_control_values_are_ignored_not_fatal() {
    gst::init().unwrap();
    let control = ControlHandle::new();
    let sender = Sender::new(test_config(Codec::H264), control.clone()).unwrap();
    control.send(vec![
        Command::SetResolution(0, 720),
        Command::SetResolution(1280, 0),
        Command::SetFps(0),
        Command::Stop,
    ]);
    let config = sender.config.clone();
    let (result, builds) = run_counting(sender, |_| Ok(gst::Pipeline::new()));
    result.unwrap();
    // No restart for the invalid values, and the settings are unchanged.
    assert_eq!(builds, 1);
    let cfg = config.lock().unwrap();
    assert_eq!((cfg.width, cfg.height, cfg.fps), (640, 480, 30));
}

#[test]
fn odd_and_huge_values_are_clamped() {
    assert_eq!(sanitize_resolution(1281, 721), Some((1280, 720)));
    assert_eq!(sanitize_resolution(1, 100_000), Some((16, 8192)));
    assert_eq!(sanitize_resolution(0, 10), None);
    assert_eq!(sanitize_fps(0), None);
    assert_eq!(sanitize_fps(10_000), Some(240));
    assert_eq!(sanitize_bitrate(0), 100);
    let wild = Config {
        width: 0,
        height: 7,
        fps: 0,
        bitrate: u32::MAX,
        ..test_config(Codec::H264)
    }
    .sanitized();
    assert_eq!(
        (wild.width, wild.height, wild.fps, wild.bitrate),
        (640, 480, 30, 200_000)
    );
}

#[test]
fn av1_bitrate_change_rebuilds_the_pipeline() {
    gst::init().unwrap();
    let control = ControlHandle::new();
    let sender = Sender::new(test_config(Codec::AV1), control.clone()).unwrap();
    control.send(vec![Command::SetBitrate(3000)]);
    let config = sender.config.clone();
    let (result, builds) = run_counting(sender, |n| {
        Ok(if n == 1 {
            gst::Pipeline::new()
        } else {
            eos_pipeline()
        })
    });
    result.unwrap();
    assert_eq!(builds, 2);
    assert_eq!(config.lock().unwrap().bitrate, 3000);
}

#[test]
fn av1_bitrate_changes_in_a_burst_cost_one_rebuild() {
    use std::sync::atomic::{AtomicU32, Ordering};
    gst::init().unwrap();
    let control = ControlHandle::new();
    let sender = Sender::new(test_config(Codec::AV1), control.clone()).unwrap();
    control.send(vec![Command::SetBitrate(2000)]);
    let config = sender.config.clone();
    let built_at = Arc::new(Mutex::new(Vec::new()));
    let third_bitrate = Arc::new(AtomicU32::new(0));
    let feeder = {
        let control = control.clone();
        thread::spawn(move || {
            // Both land within a second of the first rebuild.
            thread::sleep(Duration::from_millis(100));
            control.send(vec![Command::SetBitrate(3000)]);
            thread::sleep(Duration::from_millis(50));
            control.send(vec![Command::SetBitrate(4000)]);
        })
    };
    let (result, builds) = {
        let built_at = built_at.clone();
        let third_bitrate = third_bitrate.clone();
        run_counting(sender, move |n| {
            built_at.lock().unwrap().push(std::time::Instant::now());
            Ok(match n {
                1 | 2 => gst::Pipeline::new(),
                _ => {
                    third_bitrate.store(config.lock().unwrap().bitrate, Ordering::SeqCst);
                    eos_pipeline()
                }
            })
        })
    };
    feeder.join().unwrap();
    result.unwrap();
    // The first change rebuilds at once; the next two share one rebuild, a
    // second later, with the latest bitrate.
    assert_eq!(builds, 3);
    assert_eq!(third_bitrate.load(Ordering::SeqCst), 4000);
    let built_at = built_at.lock().unwrap();
    assert!(built_at[2] - built_at[1] >= AV1_REBUILD_MIN_INTERVAL);
}

#[test]
fn rebuild_limiter_spaces_rebuilds() {
    let t0 = std::time::Instant::now();
    let mut limiter = RebuildLimiter::default();
    assert!(!limiter.due(t0));
    limiter.request();
    assert!(limiter.due(t0));
    limiter.rebuilt(t0);
    assert!(!limiter.due(t0));
    limiter.request();
    assert!(!limiter.due(t0 + Duration::from_millis(999)));
    assert!(limiter.due(t0 + AV1_REBUILD_MIN_INTERVAL));
}

#[test]
fn failed_restart_falls_back_to_the_previous_settings() {
    gst::init().unwrap();
    let control = ControlHandle::new();
    let sender = Sender::new(test_config(Codec::H264), control.clone()).unwrap();
    control.send(vec![Command::SetResolution(1280, 720)]);
    let config = sender.config.clone();
    let (result, builds) = run_counting(sender, |n| match n {
        1 => Ok(gst::Pipeline::new()),
        2 => Err(std::io::Error::other("caps rejected")),
        _ => Ok(eos_pipeline()),
    });
    result.unwrap();
    assert_eq!(builds, 3);
    let cfg = config.lock().unwrap();
    assert_eq!((cfg.width, cfg.height), (640, 480));
}

#[test]
fn set_bitrate_is_clamped_to_the_encoder_range() {
    gst::init().unwrap();
    let Ok(enc) = gst::ElementFactory::make("x264enc").build() else {
        return;
    };
    let v = clamp_to_pspec(&enc, "bitrate", 0);
    assert!(v >= 1);
    enc.set_property("bitrate", v);
    let v = clamp_to_pspec(&enc, "bitrate", u32::MAX);
    enc.set_property("bitrate", v);
}
