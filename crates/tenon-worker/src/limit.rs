//! What one worker will spend on its callers.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use axum::http::HeaderMap;

/// Which proxy in front of the worker is believed about the caller's address
/// (`TENON_TRUST_PROXY`). Only safe when nothing can reach the worker except
/// through that proxy.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum TrustProxy {
    #[default]
    Off,
    /// `Fly-Client-IP`.
    Fly,
    /// `X-Forwarded-For`.
    Xff,
}

/// An address inside a provider's own network, so not the visitor's.
fn internal(address: IpAddr) -> bool {
    match address.to_canonical() {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || (a == 100 && b & 0xc0 == 64)
        }
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unique_local() || v6.is_unicast_link_local(),
    }
}

/// The rightmost hop that is not internal; each proxy appends to the right, so
/// what a caller made up stays to the left of it.
fn forwarded_for(headers: &HeaderMap) -> Option<IpAddr> {
    let mut nearest = None;
    let lines = headers.get_all("x-forwarded-for").iter().rev();
    for line in lines {
        for hop in line.to_str().ok()?.rsplit(',') {
            let address: IpAddr = hop.trim().parse().ok()?;
            if !internal(address) {
                return Some(address);
            }
            nearest.get_or_insert(address);
        }
    }
    nearest
}

impl TrustProxy {
    pub fn parse(value: Option<&str>) -> Result<Self, String> {
        match value.map(|v| v.trim().to_ascii_lowercase()).as_deref() {
            None | Some("" | "off") => Ok(Self::Off),
            Some("fly") => Ok(Self::Fly),
            Some("xff") => Ok(Self::Xff),
            Some(other) => Err(format!(
                "TENON_TRUST_PROXY must be off, fly or xff, not `{other}`"
            )),
        }
    }

    /// The address the rate limit is counted against.
    pub(crate) fn client_ip(self, peer: Option<IpAddr>, headers: &HeaderMap) -> Option<IpAddr> {
        let forwarded = match self {
            Self::Off => None,
            Self::Fly => headers
                .get("fly-client-ip")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.trim().parse().ok()),
            Self::Xff => forwarded_for(headers),
        };
        forwarded.or(peer)
    }
}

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

/// A token bucket per client address.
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

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn headers(name: &'static str, values: &[&str]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for value in values {
            headers.append(name, value.parse().unwrap());
        }
        headers
    }

    #[test]
    fn the_rightmost_hop_the_proxy_did_not_add_itself_is_the_client() {
        let peer = Some(ip("10.0.0.9"));
        let client =
            |values: &[&str]| TrustProxy::Xff.client_ip(peer, &headers("x-forwarded-for", values));
        let real = Some(ip("198.51.100.7"));
        // Whatever the caller wrote sits to the left of what the proxy appended.
        assert_eq!(client(&["1.1.1.1, 198.51.100.7"]), real);
        assert_eq!(client(&["1.1.1.1", "198.51.100.7"]), real);
        assert_eq!(client(&["198.51.100.7, 10.1.2.3, 100.64.0.5"]), real);
        assert_eq!(client(&["2001:db8::1, fd00::2"]), Some(ip("2001:db8::1")));
        // Every hop private: the one the proxy appended.
        assert_eq!(client(&["192.168.1.4, 10.1.2.3"]), Some(ip("10.1.2.3")));
        // Nothing usable: the connecting address.
        assert_eq!(client(&[]), peer);
        assert_eq!(client(&["198.51.100.7, nonsense"]), peer);
    }

    #[test]
    fn fly_and_off_read_only_their_own_source() {
        let peer = Some(ip("10.0.0.9"));
        let fly = headers("fly-client-ip", &["198.51.100.7"]);
        assert_eq!(
            TrustProxy::Fly.client_ip(peer, &fly),
            Some(ip("198.51.100.7"))
        );
        assert_eq!(TrustProxy::Off.client_ip(peer, &fly), peer);
        assert_eq!(TrustProxy::Fly.client_ip(peer, &HeaderMap::new()), peer);
    }

    #[test]
    fn trust_is_off_unless_named() {
        assert_eq!(TrustProxy::parse(None), Ok(TrustProxy::Off));
        assert_eq!(TrustProxy::parse(Some("off")), Ok(TrustProxy::Off));
        assert_eq!(TrustProxy::parse(Some("fly")), Ok(TrustProxy::Fly));
        assert_eq!(TrustProxy::parse(Some(" XFF ")), Ok(TrustProxy::Xff));
        assert!(TrustProxy::parse(Some("true")).is_err());
    }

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
