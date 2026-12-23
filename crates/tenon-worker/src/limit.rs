//! What one worker will spend on its callers.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct Limits {
    /// Scans running at the same moment.
    pub concurrent_scans: usize,
    /// How long a request waits for one of those places.
    pub queue_wait: Duration,
    /// `POST` requests one address may send in a minute.
    pub requests_per_minute: u32,
    pub scan_timeout: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            concurrent_scans: 4,
            queue_wait: Duration::from_secs(5),
            requests_per_minute: 60,
            scan_timeout: Duration::from_secs(120),
        }
    }
}

/// Addresses remembered at once. Beyond this the idle ones are forgotten.
const MAX_TRACKED: usize = 10_000;

/// A token bucket per peer address.
pub(crate) struct RateLimiter {
    per_minute: f64,
    buckets: Mutex<HashMap<Option<IpAddr>, (f64, Instant)>>,
}

impl RateLimiter {
    pub fn new(per_minute: u32) -> Self {
        Self {
            per_minute: f64::from(per_minute),
            buckets: Mutex::default(),
        }
    }

    pub fn allow(&self, peer: Option<IpAddr>) -> bool {
        self.allow_at(peer, Instant::now())
    }

    fn allow_at(&self, peer: Option<IpAddr>, now: Instant) -> bool {
        let full = self.per_minute;
        let refilled = |(tokens, at): (f64, Instant)| {
            (tokens + now.saturating_duration_since(at).as_secs_f64() * full / 60.0).min(full)
        };
        let mut buckets = self.buckets.lock().unwrap_or_else(PoisonError::into_inner);
        if buckets.len() >= MAX_TRACKED && !buckets.contains_key(&peer) {
            buckets.retain(|_, bucket| refilled(*bucket) < full);
            // Still crowded: turn newcomers away rather than forget a spender.
            if buckets.len() >= MAX_TRACKED {
                return false;
            }
        }
        let bucket = buckets.entry(peer).or_insert((full, now));
        let tokens = refilled(*bucket);
        let allowed = tokens >= 1.0;
        *bucket = (if allowed { tokens - 1.0 } else { tokens }, now);
        allowed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_address_has_its_own_bucket_that_refills() {
        let limiter = RateLimiter::new(2);
        let now = Instant::now();
        let peer = |n| Some(IpAddr::from([10, 0, 0, n]));
        assert!(limiter.allow_at(peer(1), now));
        assert!(limiter.allow_at(peer(1), now));
        assert!(!limiter.allow_at(peer(1), now));
        assert!(limiter.allow_at(peer(2), now));
        assert!(limiter.allow_at(peer(1), now + Duration::from_secs(30)));
    }
}
