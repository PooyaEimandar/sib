//! GStreamer helpers: panic-free property setters, pipeline start and
//! stop, bus logging, and redaction of secrets in errors.

use gst::prelude::*;
use gstreamer as gst;
use gstreamer_app as gst_app;
use std::time::Duration;
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};

// Property helpers
/// Whether glib lets `set_property` change this property after construction;
/// it panics on read-only and construct-only properties.
fn prop_writable(ps: &glib::ParamSpec) -> bool {
    let flags = ps.flags();
    flags.contains(glib::ParamFlags::WRITABLE) && !flags.contains(glib::ParamFlags::CONSTRUCT_ONLY)
}

/// `value` limited to `min..=max`, or `None` for an inverted range (where
/// `Ord::clamp` would panic).
pub(super) fn clamp_to<T: Ord>(value: T, min: T, max: T) -> Option<T> {
    (min <= max).then(|| value.min(max).max(min))
}

/// Sets an integer property of any width, clamped to the property's declared
/// range. glib panics on an out-of-range value; this never does. Unknown,
/// read-only and non-integer properties are left alone.
pub(super) fn set_prop_int(elem: &gst::Element, prop: &str, value: u64) {
    let Some(ps) = elem.find_property(prop) else {
        return;
    };
    if !prop_writable(&ps) {
        return;
    }
    let value: Option<glib::Value> = if let Some(p) = ps.downcast_ref::<glib::ParamSpecUInt64>() {
        clamp_to(value, p.minimum(), p.maximum()).map(Into::into)
    } else if let Some(p) = ps.downcast_ref::<glib::ParamSpecInt64>() {
        let v = i64::try_from(value).unwrap_or(i64::MAX);
        clamp_to(v, p.minimum(), p.maximum()).map(Into::into)
    } else if let Some(p) = ps.downcast_ref::<glib::ParamSpecUInt>() {
        let v = u32::try_from(value).unwrap_or(u32::MAX);
        clamp_to(v, p.minimum(), p.maximum()).map(Into::into)
    } else if let Some(p) = ps.downcast_ref::<glib::ParamSpecInt>() {
        let v = i32::try_from(value).unwrap_or(i32::MAX);
        clamp_to(v, p.minimum(), p.maximum()).map(Into::into)
    } else {
        None
    };
    if let Some(value) = value {
        elem.set_property_from_value(prop, &value);
    }
}

/// Sets a property from its string form (booleans, enum nicks, strings).
/// Unlike `set_property_from_str`, a value that does not parse is skipped
/// with a warning instead of panicking.
pub(super) fn set_prop_from_str(elem: &gst::Element, prop: &str, value: &str) {
    let Some(ps) = elem.find_property(prop) else {
        return;
    };
    if !prop_writable(&ps) {
        return;
    }
    match glib::Value::deserialize(value, ps.value_type()) {
        Ok(v) if v.type_().is_a(ps.value_type()) => elem.set_property_from_value(prop, &v),
        _ => warn!(
            "{}: ignoring invalid value {value:?} for {prop}",
            elem.name()
        ),
    }
}

/// Whether the pipeline is NULL with no state change in flight.
pub(super) fn pipeline_is_null(p: &gst::Pipeline) -> bool {
    p.current_state() == gst::State::Null && p.pending_state() == gst::State::VoidPending
}

/// Sends EOS to a PLAYING pipeline, waits up to `timeout_ms` for it to
/// drain, then sets NULL. An error on the way is logged with `secret` masked. This blocks: async code
/// goes through [`stop_pipelines`].
pub(super) fn gst_stop_pipeline_graceful(p: &gst::Pipeline, timeout_ms: u64, secret: Option<&str>) {
    use gst::MessageView;

    if pipeline_is_null(p) {
        return;
    }

    // EOS only drains a pipeline that is PLAYING, and sending it during an
    // async state change deadlocks: `send_event` holds the pipeline's state
    // lock, which finishing the change needs, while a live source holds its
    // own lock waiting for the change. So wait for a pending change first,
    // and go straight to NULL if the pipeline does not settle in PLAYING.
    let (_, current, pending) = p.state(gst::ClockTime::from_mseconds(timeout_ms));
    let playing = current == gst::State::Playing && pending == gst::State::VoidPending;

    if playing
        && p.send_event(gst::event::Eos::new())
        && let Some(bus) = p.bus()
    {
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(timeout_ms);
        while std::time::Instant::now() < deadline {
            let Some(msg) = bus.timed_pop(gst::ClockTime::from_mseconds(50)) else {
                continue;
            };
            match msg.view() {
                MessageView::Eos(..) => break,
                MessageView::Error(..) => {
                    log_bus_message("stopping pipeline", &msg, secret);
                    break;
                }
                _ => {}
            }
        }
    }

    if let Err(e) = p.set_state(gst::State::Null) {
        warn!("gst set_state(NULL) failed: {e:?}");
    }
    let _ = p.state(gst::ClockTime::from_mseconds(timeout_ms));
}

/// Stops pipelines gracefully on the blocking pool, so draining EOS (up to
/// `timeout_ms` each) does not stall the shard's async runtime.
pub(super) async fn stop_pipelines(
    pipelines: Vec<gst::Pipeline>,
    timeout_ms: u64,
    secret: Option<String>,
) {
    if pipelines.iter().all(pipeline_is_null) {
        return;
    }
    let task = tokio::task::spawn_blocking(move || {
        for p in &pipelines {
            gst_stop_pipeline_graceful(p, timeout_ms, secret.as_deref());
        }
    });
    if let Err(e) = task.await {
        warn!("pipeline stop task failed: {e}");
    }
}

/// Sets a pipeline to NULL without blocking the caller, on a thread of its
/// own. Not the runtime's blocking pool: this runs from destructors, also
/// while a runtime shuts down and its pool takes no new work. A pipeline that
/// is already NULL is left alone.
pub(super) fn set_null_detached(pipeline: &gst::Pipeline) {
    fn set_null(pipeline: &gst::Pipeline) {
        if let Err(e) = pipeline.set_state(gst::State::Null) {
            warn!("gst set_state(NULL) failed: {e:?}");
        }
    }
    if pipeline_is_null(pipeline) {
        return;
    }
    let detached = pipeline.clone();
    let spawned = std::thread::Builder::new()
        .name("gst-stop".into())
        .spawn(move || set_null(&detached));
    if let Err(e) = spawned {
        warn!("no thread to stop a pipeline ({e}); stopping it inline");
        set_null(pipeline);
    }
}

/// Sets a started pipeline to NULL if setup fails before something else owns
/// it. [`NullOnDrop::disarm`] hands the pipeline over.
pub(super) struct NullOnDrop(Option<gst::Pipeline>);

impl NullOnDrop {
    pub(super) fn new(pipeline: &gst::Pipeline) -> Self {
        Self(Some(pipeline.clone()))
    }

    pub(super) fn disarm(mut self) {
        self.0 = None;
    }
}

impl Drop for NullOnDrop {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            set_null_detached(&p);
        }
    }
}

/// `text` with every occurrence of `secret` masked.
pub(super) fn redact(text: &str, secret: Option<&str>) -> String {
    match secret {
        Some(secret) if !secret.is_empty() => text.replace(secret, "<redacted>"),
        _ => text.to_owned(),
    }
}

/// Parses a pipeline description. The description and glib's error text can
/// quote property values such as the RTMP stream key, so the detail is logged
/// here with `secret` masked, and the caller (whose error may reach a client)
/// gets a generic error.
pub(super) fn launch_pipeline(
    what: &str,
    desc: &str,
    secret: Option<&str>,
) -> std::io::Result<gst::Pipeline> {
    let element = gst::parse::launch(desc).map_err(|e| {
        error!(
            "{what} pipeline failed to parse: {}\npipeline: {}",
            redact(&e.to_string(), secret),
            redact(desc, secret)
        );
        std::io::Error::other(format!("could not build the {what} pipeline"))
    })?;
    element
        .downcast::<gst::Pipeline>()
        .map_err(|_| std::io::Error::other(format!("the {what} description is not a pipeline")))
}

pub(super) fn gst_has_element(name: &str) -> bool {
    gst::ElementFactory::find(name).is_some()
}

/// Logs one bus message, with `secret` masked. Returns `true` for an error or
/// EOS: the pipeline produces nothing more after either.
pub(super) fn log_bus_message(what: &str, msg: &gst::Message, secret: Option<&str>) -> bool {
    use gst::MessageView;
    match msg.view() {
        MessageView::Error(e) => {
            error!(
                "{what}: gst error from {:?}: {} (debug: {:?})",
                e.src().map(|s| s.path_string()),
                redact(&e.error().to_string(), secret),
                e.debug().map(|d| redact(&d, secret))
            );
            true
        }
        MessageView::Warning(w) => {
            warn!(
                "{what}: gst warning from {:?}: {} (debug: {:?})",
                w.src().map(|s| s.path_string()),
                redact(&w.error().to_string(), secret),
                w.debug().map(|d| redact(&d, secret))
            );
            false
        }
        MessageView::StateChanged(s) => {
            if let Some(src) = msg.src()
                && src.type_().name() == "GstPipeline"
            {
                info!(
                    "{what}: gst state changed: {:?} -> {:?}",
                    s.old(),
                    s.current()
                );
            }
            false
        }
        MessageView::Eos(..) => {
            warn!("{what}: gst EOS");
            true
        }
        _ => false,
    }
}

/// Polls a pipeline's bus until `stop` fires or, when `stop_on_end` is set,
/// until the pipeline reports an error or EOS. Returns `true` in that case.
pub(super) async fn watch_bus(
    what: &str,
    bus: &gst::Bus,
    stop: &CancellationToken,
    secret: Option<&str>,
    stop_on_end: bool,
) -> bool {
    let mut tick = tokio::time::interval(Duration::from_millis(50));
    loop {
        tokio::select! {
            _ = stop.cancelled() => return false,
            _ = tick.tick() => {
                while let Some(msg) = bus.pop() {
                    if log_bus_message(what, &msg, secret) && stop_on_end {
                        return true;
                    }
                }
            }
        }
    }
}

pub(super) fn spawn_gst_bus_logger(
    pipeline: &gst::Pipeline,
    stop: CancellationToken,
) -> std::io::Result<tokio::task::JoinHandle<()>> {
    let bus = pipeline
        .bus()
        .ok_or_else(|| std::io::Error::other("GStreamer pipeline has no bus"))?;
    Ok(tokio::spawn(async move {
        watch_bus("encoder", &bus, &stop, None, false).await;
        info!("gst bus logger stopped");
    }))
}

/// Builds a pipeline and sets it PLAYING on the blocking pool: parsing a
/// description loads plugins, and starting a live source can block for a
/// long time. If the caller goes away first, the pipeline is set NULL.
pub(super) async fn start_pipeline_blocking<T: Send + 'static>(
    what: &'static str,
    build: impl FnOnce() -> std::io::Result<(gst::Pipeline, T)> + Send + 'static,
) -> std::io::Result<(gst::Pipeline, T)> {
    let task = tokio::task::spawn_blocking(move || {
        let (pipeline, parts) = build()?;
        let guard = NullOnDrop::new(&pipeline);
        pipeline.set_state(gst::State::Playing).map_err(|e| {
            std::io::Error::other(format!("{what} set_state(Playing) failed: {e:?}"))
        })?;
        Ok::<_, std::io::Error>((guard, pipeline, parts))
    });
    let (guard, pipeline, parts) = task
        .await
        .map_err(|e| std::io::Error::other(format!("{what} pipeline task failed: {e}")))??;
    guard.disarm();
    Ok((pipeline, parts))
}

// Keep at most `max_buffers` raw buffers when the pipeline falls behind its
// feeder. Drop the oldest queued buffer so recovery favors current media
// instead of stale media.
pub(super) fn configure_live_source(
    appsrc: &gst_app::AppSrc,
    max_buffers: u64,
) -> std::io::Result<()> {
    if appsrc.find_property("max-buffers").is_none() || appsrc.find_property("leaky-type").is_none()
    {
        return Err(std::io::Error::other(
            "WebRTC capture requires GStreamer 1.20 or newer",
        ));
    }
    appsrc.set_property("block", false);
    appsrc.set_property("max-buffers", max_buffers);
    appsrc.set_property("max-bytes", 0u64);
    appsrc.set_property_from_str("leaky-type", "downstream");
    Ok(())
}

// Keep at most two raw frames when an encoder falls behind capture.
pub(super) fn configure_raw_source(appsrc: &gst_app::AppSrc) -> std::io::Result<()> {
    configure_live_source(appsrc, 2)
}
