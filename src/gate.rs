//! Cloud request gate: serialises Xiaomi cloud calls and honours the
//! server-issued `wait_second` cooldown.
//!
//! Design (from notes/owen-throttle-cache.md; thresholds marked as
//! experience values are unmeasured and should be tuned against real
//! `wait_second` responses):
//!   * one cloud request in flight at a time (semaphore of 1),
//!   * a small minimum interval between requests (default 350 ms),
//!   * `wait_second` from the server becomes a hard cooldown: no cloud
//!     call leaves before it expires, and the throttled call itself is
//!     reported to the caller instead of being retried automatically,
//!   * the device list is cached (default TTL 30 min) so listing devices
//!     normally costs no cloud request at all.
//!
//! Explicit user commands are never debounced or coalesced here: once a
//! caller holds the permit and any active cooldown has passed, its
//! request goes out immediately.

use std::sync::Mutex;
use std::time::{Duration, Instant};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

pub const DEFAULT_MIN_INTERVAL: Duration = Duration::from_millis(350);
pub const DEFAULT_DEVICE_LIST_TTL: Duration = Duration::from_secs(30 * 60);

struct GateState {
    last_request: Option<Instant>,
    cooldown_until: Option<Instant>,
}

pub struct CloudGate {
    semaphore: std::sync::Arc<Semaphore>,
    state: Mutex<GateState>,
    min_interval: Duration,
}

impl CloudGate {
    pub fn new(min_interval: Duration) -> Self {
        Self {
            semaphore: std::sync::Arc::new(Semaphore::new(1)),
            state: Mutex::new(GateState {
                last_request: None,
                cooldown_until: None,
            }),
            min_interval,
        }
    }

    /// Wait for the serial slot, any active `wait_second` cooldown and the
    /// minimum interval, then return the permit. Hold the permit for the
    /// whole cloud request and call [`CloudGate::note_finished`] before
    /// dropping it.
    pub async fn acquire(&self) -> OwnedSemaphorePermit {
        let permit = self
            .semaphore
            .clone()
            .acquire_owned()
            .await
            .expect("cloud gate semaphore never closed");
        let wait = {
            let state = self.state.lock().expect("gate state poisoned");
            let now = Instant::now();
            let mut ready_at = now;
            if let Some(until) = state.cooldown_until {
                ready_at = ready_at.max(until);
            }
            if let Some(last) = state.last_request {
                ready_at = ready_at.max(last + self.min_interval);
            }
            ready_at.saturating_duration_since(now)
        };
        if !wait.is_zero() {
            tokio::time::sleep(wait).await;
        }
        permit
    }

    /// Record that a cloud request just finished. Pass the server's
    /// `wait_second` when the response was throttled; it becomes a hard
    /// cooldown (plus a small fixed margin) for the next caller.
    pub fn note_finished(&self, wait_second: Option<u64>) {
        let now = Instant::now();
        let mut state = self.state.lock().expect("gate state poisoned");
        state.last_request = Some(now);
        if let Some(wait) = wait_second {
            if wait > 0 {
                state.cooldown_until =
                    Some(now + Duration::from_secs(wait) + Duration::from_millis(500));
            }
        }
    }

    /// Remaining cooldown, for status messages. Zero when clear.
    pub fn cooldown_remaining(&self) -> Duration {
        let state = self.state.lock().expect("gate state poisoned");
        match state.cooldown_until {
            Some(until) => until.saturating_duration_since(Instant::now()),
            None => Duration::ZERO,
        }
    }
}

impl Default for CloudGate {
    fn default() -> Self {
        Self::new(DEFAULT_MIN_INTERVAL)
    }
}

/// In-memory cache for the raw `/home/device_list` response value.
pub struct DeviceListCache {
    inner: Mutex<Option<(Instant, serde_json::Value)>>,
    ttl: Duration,
}

impl DeviceListCache {
    pub fn new(ttl: Duration) -> Self {
        Self {
            inner: Mutex::new(None),
            ttl,
        }
    }

    /// Cached value if still fresh.
    pub fn get_fresh(&self) -> Option<serde_json::Value> {
        let inner = self.inner.lock().expect("device cache poisoned");
        match &*inner {
            Some((at, value)) if at.elapsed() < self.ttl => Some(value.clone()),
            _ => None,
        }
    }

    /// Cached value regardless of age (stale fallback).
    pub fn get_any(&self) -> Option<serde_json::Value> {
        let inner = self.inner.lock().expect("device cache poisoned");
        inner.as_ref().map(|(_, value)| value.clone())
    }

    pub fn put(&self, value: serde_json::Value) {
        let mut inner = self.inner.lock().expect("device cache poisoned");
        *inner = Some((Instant::now(), value));
    }
}

impl Default for DeviceListCache {
    fn default() -> Self {
        Self::new(DEFAULT_DEVICE_LIST_TTL)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn min_interval_spaces_requests() {
        let gate = CloudGate::new(Duration::from_millis(120));
        let start = Instant::now();
        {
            let _permit = gate.acquire().await;
            gate.note_finished(None);
        }
        {
            let _permit = gate.acquire().await;
            gate.note_finished(None);
        }
        assert!(start.elapsed() >= Duration::from_millis(120));
    }

    #[tokio::test]
    async fn wait_second_becomes_cooldown() {
        let gate = CloudGate::new(Duration::ZERO);
        {
            let _permit = gate.acquire().await;
            gate.note_finished(Some(1));
        }
        assert!(gate.cooldown_remaining() > Duration::from_millis(500));
        let start = Instant::now();
        let _permit = gate.acquire().await;
        assert!(start.elapsed() >= Duration::from_secs(1));
        gate.note_finished(None);
    }

    #[test]
    fn device_list_cache_ttl() {
        let cache = DeviceListCache::new(Duration::from_millis(50));
        assert!(cache.get_fresh().is_none());
        cache.put(serde_json::json!({"result": {"list": []}}));
        assert!(cache.get_fresh().is_some());
        std::thread::sleep(Duration::from_millis(60));
        assert!(cache.get_fresh().is_none());
        assert!(cache.get_any().is_some());
    }
}
