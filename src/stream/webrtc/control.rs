//! Pacing for client requests: offer rate limit, keyframe throttle,
//! debounced encoder restarts and bitrate adaptation.

use super::config::StreamCtrl;
use std::time::{Duration, Instant};

/// Shortest gap between keyframes forced by the peer's requests.
pub(super) const KEYFRAME_MIN_INTERVAL: Duration = Duration::from_millis(500);

/// Shortest time between two encoder restarts that size/fps `Ctrl` messages
/// cause; a burst of such messages is coalesced into one restart.
pub(super) const RESTART_MIN_INTERVAL: Duration = Duration::from_secs(1);

/// Quiet time after the last restarting `Ctrl` before the restart runs.
pub(super) const RESTART_DEBOUNCE: Duration = Duration::from_millis(250);

/// `Offer` messages a session may send in a burst, and the rate at which that
/// allowance refills. Each offer binds a UDP port and builds encoder pipelines.
pub(super) const OFFER_BURST: f64 = 3.0;
pub(super) const OFFERS_PER_SEC: f64 = 0.5;

/// A token bucket: up to `capacity` events at once, refilled at `per_sec`.
#[derive(Debug, Clone)]
pub(super) struct TokenBucket {
    capacity: f64,
    per_sec: f64,
    tokens: f64,
    last: Instant,
}

impl TokenBucket {
    pub(super) fn new(capacity: f64, per_sec: f64, now: Instant) -> Self {
        Self {
            capacity,
            per_sec,
            tokens: capacity,
            last: now,
        }
    }

    /// Takes one token if there is one at `now`.
    pub(super) fn try_take(&mut self, now: Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.last = self.last.max(now);
        self.tokens = (self.tokens + elapsed * self.per_sec).min(self.capacity);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// Limits requested keyframes to one per [`KEYFRAME_MIN_INTERVAL`]. The
/// encoder's startup keyframe does not count: the first request (from the
/// peer connecting, or a PLI) is always granted.
#[derive(Debug, Default)]
pub(super) struct KeyframeThrottle {
    last: Option<Instant>,
}

impl KeyframeThrottle {
    /// Whether a keyframe may be requested at `now`; if so, records it.
    pub(super) fn allow(&mut self, now: Instant) -> bool {
        let allowed = self
            .last
            .is_none_or(|last| now.saturating_duration_since(last) >= KEYFRAME_MIN_INTERVAL);
        if allowed {
            self.last = Some(now);
        }
        allowed
    }
}

/// When the encoder restart a size/fps `Ctrl` asks for runs: after
/// [`RESTART_DEBOUNCE`] of quiet, and at least [`RESTART_MIN_INTERVAL`]
/// after the previous restart. A burst of `Ctrl`s thus costs one restart.
#[derive(Debug, Default)]
pub(super) struct RestartSchedule {
    pub(super) due: Option<Instant>,
    last: Option<Instant>,
}

impl RestartSchedule {
    /// Asks for a restart at `now`, pushing a pending one back.
    pub(super) fn request(&mut self, now: Instant) {
        let quiet = now + RESTART_DEBOUNCE;
        let spaced = self.last.map(|t| t + RESTART_MIN_INTERVAL);
        self.due = Some(spaced.map_or(quiet, |s| s.max(quiet)));
    }

    pub(super) fn cancel(&mut self) {
        self.due = None;
    }

    /// Takes the pending restart if it is due at `now`.
    pub(super) fn take_due(&mut self, now: Instant) -> bool {
        if self.due.is_some_and(|d| d <= now) {
            self.due = None;
            self.last = Some(now);
            true
        } else {
            false
        }
    }
}

pub(super) fn ctrl_needs_restart(prev: &StreamCtrl, next: &StreamCtrl) -> bool {
    prev.width != next.width || prev.height != next.height || prev.fps != next.fps
}

/// The bitrate (kbps) to move to after a client reported `available_bps`, or
/// `None` to keep `current`. The result stays within
/// [`StreamCtrl::KBPS_RANGE`] and never exceeds `ceiling`, the bitrate the
/// client chose with `Ctrl`. Without a usable estimate nothing changes.
pub(super) fn adapted_bitrate(
    current: i32,
    ceiling: i32,
    available_bps: Option<f64>,
) -> Option<i32> {
    let avail = available_bps.filter(|a| a.is_finite() && *a > 0.0)?;
    let (min, max) = StreamCtrl::KBPS_RANGE;
    let ceiling = ceiling.clamp(min, max);
    let base = current.clamp(min, ceiling);
    let target_bps = f64::from(base) * 1000.0;
    let factor = if avail < 0.90 * target_bps {
        0.75
    } else if avail < 1.15 * target_bps {
        0.85
    } else if avail > 1.6 * target_bps {
        1.10
    } else {
        1.0
    };
    let next = ((f64::from(base) * factor).round() as i32).clamp(min, ceiling);
    (next != current).then_some(next)
}
