//! The shared audio capture: one pipeline opens the configured source,
//! encodes Opus once for every viewer, and hands raw audio to RTMP.

use super::config::AudioSource;
use super::gst_util::{NullOnDrop, gst_has_element, launch_pipeline, start_pipeline_blocking};
use super::hub::{
    Hub, HubCore, HubRegistry, SubscribeFn, Subscription, next_hub_id, spawn_hub_watcher,
};
use bytes::Bytes;
use gst::prelude::*;
use gstreamer as gst;
use gstreamer_app as gst_app;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::broadcast;
use tokio_util::sync::CancellationToken;
use tracing::warn;

/// The raw audio the audio hub hands out, and the RTMP pipeline takes.
pub(super) const RAW_AUDIO_CAPS: &str =
    "audio/x-raw,format=S16LE,layout=interleaved,rate=48000,channels=2";
pub(super) const RAW_AUDIO_BYTES_PER_SEC: usize = 48_000 * 2 * 2;

/// Opus packets queued per viewer before a slow one skips ahead (1 s).
const OPUS_FANOUT: usize = 50;

/// Raw audio buffers queued for the RTMP broadcast (about 0.5 s of 10 ms).
const RAW_AUDIO_FANOUT: usize = 50;

/// The play time of `len` bytes of [`RAW_AUDIO_CAPS`] audio.
pub(super) fn raw_audio_duration(len: usize) -> Duration {
    Duration::from_nanos(
        (len as u64).saturating_mul(1_000_000_000) / RAW_AUDIO_BYTES_PER_SEC as u64,
    )
}

/// One Opus packet, as every viewer's audio track sends it.
#[derive(Clone)]
pub(super) struct AudioPacket {
    pub(super) data: Bytes,
    pub(super) duration: Duration,
}

pub(super) struct AudioHub {
    pub(super) core: HubCore,
    /// Opus packets for viewers; `None` when this host has no Opus encoder,
    /// and viewers stream video only.
    pub(super) opus: Option<broadcast::Sender<AudioPacket>>,
    /// Raw audio ([`RAW_AUDIO_CAPS`]) for the RTMP broadcast.
    pub(super) raw: broadcast::Sender<Bytes>,
}

impl Hub for AudioHub {
    const WHAT: &'static str = "audio";
    fn core(&self) -> &HubCore {
        &self.core
    }
}

pub(super) static AUDIO_HUBS: HubRegistry<AudioHub> = HubRegistry::new();

/// Whether `source` names an audio source. A disabled one is never opened:
/// nothing leases or starts the audio hub then.
pub(super) fn audio_enabled(source: &AudioSource) -> bool {
    *source != AudioSource::Disabled
}

/// The audio capture pipeline for the `audio_src` description: raw audio
/// into `appsink name=rawsink`, and with `opus`, Opus into `appsink
/// name=opussink`.
fn build_audio_pipeline(
    audio_src: &str,
    opus: bool,
) -> std::io::Result<(gst::Pipeline, Option<gst_app::AppSink>, gst_app::AppSink)> {
    let opus_branch = if opus {
        "t. !
            queue leaky=downstream max-size-buffers=8 max-size-bytes=0 max-size-time=0 !
            opusenc bitrate=64000 frame-size=20 !
            opusparse !
            appsink name=opussink emit-signals=true sync=false max-buffers=2 drop=true"
    } else {
        ""
    };
    // low latency: leaky queues, small appsink queues
    let desc = format!(
        "{audio_src} !
        queue leaky=downstream max-size-buffers=8 max-size-bytes=0 max-size-time=0 !
        audioconvert !
        audioresample !
        {RAW_AUDIO_CAPS} !
        tee name=t
        t. !
            queue leaky=downstream max-size-buffers=8 max-size-bytes=0 max-size-time=0 !
            appsink name=rawsink emit-signals=true sync=false max-buffers=2 drop=true
        {opus_branch}"
    );

    let pipeline = launch_pipeline("audio", &desc, None)?;
    let appsink = |name: &str| -> std::io::Result<gst_app::AppSink> {
        pipeline
            .by_name(name)
            .ok_or_else(|| std::io::Error::other(format!("appsink {name} not found")))?
            .downcast::<gst_app::AppSink>()
            .map_err(|e| std::io::Error::other(format!("{name} not AppSink: {e:?}")))
    };
    let raw = appsink("rawsink")?;
    let opus = opus.then(|| appsink("opussink")).transpose()?;
    Ok((pipeline, opus, raw))
}

/// Calls `send` with each buffer `appsink` produces and its duration, but
/// only while `has_receivers` says someone listens: copying out buffers no
/// one reads is wasted work.
fn fan_out_samples(
    appsink: &gst_app::AppSink,
    has_receivers: impl Fn() -> bool + Send + Sync + 'static,
    send: impl Fn(Bytes, Option<Duration>) + Send + Sync + 'static,
) {
    appsink.set_callbacks(
        gst_app::AppSinkCallbacks::builder()
            .new_sample(move |sink| {
                let sample = sink.pull_sample().map_err(|_| gst::FlowError::Eos)?;
                if !has_receivers() {
                    return Ok(gst::FlowSuccess::Ok);
                }
                let buffer = sample.buffer().ok_or(gst::FlowError::Error)?;
                let map = buffer.map_readable().map_err(|_| gst::FlowError::Error)?;
                let duration = buffer
                    .duration()
                    .map(|d| Duration::from_nanos(d.nseconds()))
                    .filter(|d| !d.is_zero());
                send(Bytes::copy_from_slice(map.as_slice()), duration);
                Ok(gst::FlowSuccess::Ok)
            })
            .build(),
    );
}

/// Whether this host can encode Opus for viewers.
fn has_opus() -> bool {
    gst_has_element("opusenc") && gst_has_element("opusparse")
}

pub(super) async fn start_audio_hub(audio_src: String) -> std::io::Result<AudioHub> {
    let opus = has_opus();
    if !opus {
        warn!(
            "Missing opusenc/opusparse (gst-plugins-base/bad): viewers get no audio; \
             RTMP still does"
        );
    }
    let opus_tx = opus.then(|| broadcast::channel::<AudioPacket>(OPUS_FANOUT).0);
    let (raw_tx, _) = broadcast::channel::<Bytes>(RAW_AUDIO_FANOUT);
    let (callback_opus, callback_raw) = (opus_tx.clone(), raw_tx.clone());
    let (pipeline, ()) = start_pipeline_blocking("audio", move || {
        let (pipeline, opus_sink, raw_sink) = build_audio_pipeline(&audio_src, opus)?;
        if let (Some(sink), Some(tx)) = (opus_sink, callback_opus) {
            let probe = tx.clone();
            fan_out_samples(
                &sink,
                move || probe.receiver_count() > 0,
                move |data, duration| {
                    let duration = duration.unwrap_or(Duration::from_millis(20));
                    let _ = tx.send(AudioPacket { data, duration });
                },
            );
        }
        let probe = callback_raw.clone();
        fan_out_samples(
            &raw_sink,
            move || probe.receiver_count() > 0,
            move |data, _| {
                let _ = callback_raw.send(data);
            },
        );
        Ok((pipeline, ()))
    })
    .await?;
    let started = NullOnDrop::new(&pipeline);

    let id = next_hub_id();
    let stop = CancellationToken::new();
    let bus_handle = spawn_hub_watcher(&AUDIO_HUBS, id, &pipeline, &stop)?;

    started.disarm();
    Ok(AudioHub {
        core: HubCore {
            id,
            pipeline,
            stop,
            bus_handle,
        },
        opus: opus_tx,
        raw: raw_tx,
    })
}

/// The shared audio hub for `source`, started if there is none. The source
/// of whoever starts it is used. The caller must hold a lease on
/// [`AUDIO_HUBS`].
pub(super) async fn ensure_audio_hub(source: &AudioSource) -> std::io::Result<Arc<AudioHub>> {
    let Some(desc) = source.launch_desc()? else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "audio is disabled",
        ));
    };
    AUDIO_HUBS.ensure(|| start_audio_hub(desc)).await
}

/// Subscribes to the shared audio's Opus packets, starting it if needed.
pub(super) async fn subscribe_opus(
    source: AudioSource,
) -> std::io::Result<Subscription<AudioPacket>> {
    let missing =
        || std::io::Error::other("Missing opusenc/opusparse. Install the GStreamer Opus plugins.");
    // Checked first, so a viewer that cannot get audio never opens the device.
    if !has_opus() {
        return Err(missing());
    }
    let hub = ensure_audio_hub(&source).await?;
    let tx = hub.opus.as_ref().ok_or_else(missing)?;
    Ok((tx.subscribe(), hub.core.stop.clone()))
}

/// Subscribes to the shared audio's raw audio, starting it if needed.
async fn subscribe_raw_audio(source: AudioSource) -> std::io::Result<Subscription<Bytes>> {
    let hub = ensure_audio_hub(&source).await?;
    Ok((hub.raw.subscribe(), hub.core.stop.clone()))
}

pub(super) fn opus_subscriber(source: AudioSource) -> SubscribeFn<AudioPacket> {
    Arc::new(move || Box::pin(subscribe_opus(source.clone())))
}

pub(super) fn raw_audio_subscriber(source: AudioSource) -> SubscribeFn<Bytes> {
    Arc::new(move || Box::pin(subscribe_raw_audio(source.clone())))
}
