//! Deterministic core of Tenon. No network I/O and no model calls live here.
//!
//! All timestamps are Unix milliseconds and are passed in by the caller, so that
//! every time-dependent rule can be tested exactly.

pub mod canonical;
pub mod crypto;
pub mod handshake;
pub mod lock;
pub mod quota;
pub mod receipt;
pub mod replay;
pub mod sanitize;
pub mod state_dir;
pub mod store;
pub mod taint;

/// Maximum accepted difference between a frame's timestamp and the local clock.
pub const MAX_SKEW_MS: u64 = 120_000;

/// Current Unix time in milliseconds.
pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// True when `timestamp_ms` is within [`MAX_SKEW_MS`] of `now_ms`, either side.
pub fn within_skew(timestamp_ms: u64, now_ms: u64) -> bool {
    now_ms.abs_diff(timestamp_ms) <= MAX_SKEW_MS
}
