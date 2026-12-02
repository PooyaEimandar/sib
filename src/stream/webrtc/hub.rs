//! Shared hubs: one capture pipeline whose output many subscribers share
//! through a broadcast channel, kept running by leases, with feeds that
//! rejoin a hub after it fails. The screen and the audio source are each
//! captured by one hub, so a device is opened at most once at a time,
//! however many viewers (and the RTMP broadcast) use it.

use super::gst_util::{gst_stop_pipeline_graceful, set_null_detached, watch_bus};
use gst::prelude::*;
use gstreamer as gst;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::{RwLock, broadcast};
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

/// Delay before a feed rejoins its hub after the hub failed; it doubles up
/// to the maximum.
const FEED_RETRY_MIN: Duration = Duration::from_secs(1);
const FEED_RETRY_MAX: Duration = Duration::from_secs(30);

/// What every hub has: its pipeline, the token that stops its tasks, and the
/// bus watcher that retires the hub when the pipeline fails.
pub(super) struct HubCore {
    /// Identifies this hub in its registry, so a failed hub's watcher
    /// removes only itself.
    pub(super) id: u64,
    pub(super) pipeline: gst::Pipeline,
    pub(super) stop: CancellationToken,
    pub(super) bus_handle: tokio::task::JoinHandle<()>,
}

impl HubCore {
    /// Whether the hub's bus watcher still runs. It ends when capture fails
    /// (and retires the hub) or when the runtime it was spawned on shuts
    /// down, as when a server is stopped and started again.
    pub(super) fn is_running(&self) -> bool {
        !self.bus_handle.is_finished()
    }
}

impl Drop for HubCore {
    fn drop(&mut self) {
        // Subscribers see `stop` and rejoin a new hub if they still run.
        self.stop.cancel();
        self.bus_handle.abort();
        set_null_detached(&self.pipeline);
    }
}

/// A shared capture kept in a [`HubRegistry`].
pub(super) trait Hub: Send + Sync + 'static {
    /// Names the hub in logs.
    const WHAT: &'static str;
    fn core(&self) -> &HubCore;
}

/// The process-wide home of one kind of hub: the running hub, if any, and
/// the number of leases that keep it running.
pub(super) struct HubRegistry<H> {
    leases: AtomicU64,
    pub(super) slot: RwLock<Option<Arc<H>>>,
}

impl<H: Hub> HubRegistry<H> {
    pub(super) const fn new() -> Self {
        Self {
            leases: AtomicU64::new(0),
            slot: RwLock::const_new(None),
        }
    }

    /// Keeps the hub running (once started) until the lease is dropped.
    pub(super) fn lease(&'static self) -> HubLease<H> {
        self.leases.fetch_add(1, Ordering::AcqRel);
        HubLease { registry: self }
    }

    pub(super) fn leases(&self) -> u64 {
        self.leases.load(Ordering::Acquire)
    }

    /// Stops the hub if no lease is held. It awaits nothing, so it works
    /// without a running runtime: dropping the hub cancels its tasks and
    /// sets its pipeline to NULL on a thread of its own.
    fn stop_if_idle(&self) {
        // A held lock belongs to `ensure` or `retire`, which run this check
        // again once they release it (see `IdleRecheck`): the holder may be
        // the task of a runtime that was just dropped, which an abort does
        // not stop at once.
        let Ok(mut slot) = self.slot.try_write() else {
            return;
        };
        // Checked under the lock: a subscriber that takes a lease after this
        // point waits for the lock and then starts a new hub.
        if self.leases() != 0 {
            return;
        }
        let hub = slot.take();
        drop(slot);
        if hub.is_some() {
            info!("stopping {} hub (no subscriber)", H::WHAT);
        }
    }

    /// The running hub, started with `start` if there is none.
    ///
    /// The caller must hold a lease, or the hub may be stopped as soon as it
    /// starts.
    pub(super) async fn ensure<F>(
        &'static self,
        start: impl FnOnce() -> F,
    ) -> std::io::Result<Arc<H>>
    where
        F: Future<Output = std::io::Result<H>>,
    {
        // Dropped after any guard below.
        let _recheck = IdleRecheck { registry: self };

        // fast path; the guard is released before anything is awaited
        let running = self
            .slot
            .read()
            .await
            .as_ref()
            .filter(|h| h.core().is_running())
            .cloned();
        if let Some(h) = running {
            return Ok(h);
        }

        // Check again and build under the write lock, so subscribers starting
        // together share one hub instead of each opening the device.
        let mut guard = self.slot.write().await;
        if let Some(h) = guard.as_ref() {
            if h.core().is_running() {
                return Ok(h.clone());
            }
            warn!("replacing a {} hub whose tasks have ended", H::WHAT);
            drop(guard.take());
        }
        let hub = Arc::new(start().await?);
        *guard = Some(hub.clone());
        info!("{} hub started", H::WHAT);
        Ok(hub)
    }

    /// Removes the hub `id`, whose pipeline failed, and stops it, so the
    /// next subscriber (a new one, or a running one rejoining) builds a new
    /// one instead of subscribing to a dead pipeline.
    async fn retire(&'static self, id: u64) {
        let _recheck = IdleRecheck { registry: self };
        let hub = {
            let mut slot = self.slot.write().await;
            if slot.as_ref().is_some_and(|h| h.core().id == id) {
                slot.take()
            } else {
                None
            }
        };
        if let Some(hub) = hub {
            warn!("{} pipeline failed; its subscribers restart it", H::WHAT);
            stop_hub(hub).await;
        }
    }
}

/// Stops a hub off the async runtime. Its `Drop` then finds the pipeline NULL.
pub(super) async fn stop_hub<H: Hub>(hub: Arc<H>) {
    hub.core().stop.cancel();
    let task = tokio::task::spawn_blocking(move || {
        gst_stop_pipeline_graceful(&hub.core().pipeline, 1500, None);
        drop(hub);
    });
    if let Err(e) = task.await {
        warn!("{} stop task failed: {e}", H::WHAT);
    }
}

/// Watches a hub's bus, and retires the hub `id` from `registry` once its
/// pipeline reports an error or EOS. Ends on `stop`.
pub(super) fn spawn_hub_watcher<H: Hub>(
    registry: &'static HubRegistry<H>,
    id: u64,
    pipeline: &gst::Pipeline,
    stop: &CancellationToken,
) -> std::io::Result<tokio::task::JoinHandle<()>> {
    let bus = pipeline
        .bus()
        .ok_or_else(|| std::io::Error::other(format!("{} pipeline has no bus", H::WHAT)))?;
    let watch_stop = stop.child_token();
    Ok(tokio::spawn(async move {
        if watch_bus(H::WHAT, &bus, &watch_stop, None, true).await {
            registry.retire(id).await;
        }
    }))
}

pub(super) fn next_hub_id() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// Keeps a hub running while a subscriber uses it: a session whose media
/// runs, or the RTMP broadcast. The last lease dropped stops the hub.
/// Sessions without media (not yet negotiated, or after their peer ended)
/// hold none, so a connected but idle browser does not keep a device open.
pub(super) struct HubLease<H: Hub> {
    registry: &'static HubRegistry<H>,
}

impl<H: Hub> Drop for HubLease<H> {
    fn drop(&mut self) {
        if self.registry.leases.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.registry.stop_if_idle();
        }
    }
}

/// Stops the hub, once dropped, if no lease is held then. Taken before the
/// registry's lock, so it runs after the lock is released, also when the
/// holder is cancelled or aborted: a lease dropped while the lock was held
/// could not stop the hub itself.
pub(super) struct IdleRecheck<H: Hub> {
    pub(super) registry: &'static HubRegistry<H>,
}

impl<H: Hub> Drop for IdleRecheck<H> {
    fn drop(&mut self) {
        if self.registry.leases() == 0 {
            self.registry.stop_if_idle();
        }
    }
}

/// A hub's channel and the token that fires when that hub stops (also when
/// its channel is not closed yet).
pub(super) type Subscription<T> = (broadcast::Receiver<T>, CancellationToken);

/// Subscribes to a hub, starting it if needed. The caller holds the lease.
pub(super) type SubscribeFn<T> = Arc<
    dyn Fn() -> std::pin::Pin<Box<dyn Future<Output = std::io::Result<Subscription<T>>> + Send>>
        + Send
        + Sync,
>;

/// What [`Feed::next`] produced.
pub(super) enum FeedEvent<T> {
    Item(T),
    /// The hub stopped (it failed and was retired); the feed rejoins later.
    Lost,
    /// The feed (re)joined a hub.
    Joined,
    /// Joining failed; the feed tries again after the delay.
    RetryFailed(std::io::Error, Duration),
}

/// One subscriber's view of a hub. When the hub stops, the feed rejoins
/// (which starts a new hub), retrying with backoff. A subscriber that falls
/// behind skips to current items.
pub(super) struct Feed<T> {
    subscribe: SubscribeFn<T>,
    current: Option<Subscription<T>>,
    /// A join in progress. It runs as a task of its own, so `next` stays
    /// cancel safe: dropping `next` neither loses nor restarts the join.
    pending: Option<tokio::task::JoinHandle<std::io::Result<Subscription<T>>>>,
    retry_at: Instant,
    pub(super) delay: Duration,
    pub(super) retry_min: Duration,
    pub(super) retry_max: Duration,
    joined_at: Instant,
}

impl<T: Clone + Send + 'static> Feed<T> {
    /// A feed that joins its hub on the first [`Feed::next`].
    pub(super) fn new(subscribe: SubscribeFn<T>) -> Self {
        let now = Instant::now();
        Self {
            subscribe,
            current: None,
            pending: None,
            retry_at: now,
            delay: FEED_RETRY_MIN,
            retry_min: FEED_RETRY_MIN,
            retry_max: FEED_RETRY_MAX,
            joined_at: now,
        }
    }

    /// A feed already joined to a hub through `subscription`.
    pub(super) fn joined(subscribe: SubscribeFn<T>, subscription: Subscription<T>) -> Self {
        let mut feed = Self::new(subscribe);
        feed.current = Some(subscription);
        feed
    }

    /// Drops the items queued so far, which went stale while nothing read
    /// them.
    pub(super) fn skip_stale(&mut self) {
        if let Some((rx, _)) = self.current.as_mut() {
            *rx = rx.resubscribe();
        }
    }

    /// The next item or change; `None` once `stop` fires. Cancel safe.
    pub(super) async fn next(&mut self, stop: &CancellationToken) -> Option<FeedEvent<T>> {
        loop {
            if let Some((rx, hub_stopped)) = self.current.as_mut() {
                let lost = tokio::select! {
                    _ = stop.cancelled() => return None,
                    _ = hub_stopped.cancelled() => true,
                    msg = rx.recv() => match msg {
                        Ok(item) => return Some(FeedEvent::Item(item)),
                        // This subscriber fell behind; continue with current items.
                        Err(broadcast::error::RecvError::Lagged(_)) => false,
                        Err(broadcast::error::RecvError::Closed) => true,
                    },
                };
                if lost {
                    self.current = None;
                    // A hub that ran a good while before failing retries promptly.
                    if self.joined_at.elapsed() > self.retry_max {
                        self.delay = self.retry_min;
                    }
                    self.retry_at = Instant::now() + self.delay;
                    return Some(FeedEvent::Lost);
                }
                continue;
            }
            if self.pending.is_none() {
                tokio::select! {
                    _ = stop.cancelled() => return None,
                    _ = tokio::time::sleep_until(self.retry_at.into()) => {}
                }
                self.delay = self.delay.saturating_mul(2).min(self.retry_max);
                self.pending = Some(tokio::spawn((self.subscribe)()));
            }
            let Some(pending) = self.pending.as_mut() else {
                continue;
            };
            let joined = tokio::select! {
                _ = stop.cancelled() => return None,
                joined = pending => joined,
            };
            self.pending = None;
            match joined.map_err(std::io::Error::other).and_then(|r| r) {
                Ok(subscription) => {
                    self.current = Some(subscription);
                    self.joined_at = Instant::now();
                    return Some(FeedEvent::Joined);
                }
                Err(e) => {
                    self.retry_at = Instant::now() + self.delay;
                    return Some(FeedEvent::RetryFailed(e, self.delay));
                }
            }
        }
    }
}

impl<T> Drop for Feed<T> {
    fn drop(&mut self) {
        if let Some(pending) = self.pending.take() {
            pending.abort();
        }
    }
}
