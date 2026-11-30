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
