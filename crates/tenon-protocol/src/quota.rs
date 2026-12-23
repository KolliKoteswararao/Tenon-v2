//! Split token buckets: a generous one for reads and a tight one for anything
//! that changes state. Integer arithmetic only, so behaviour is exact.

const MINUTE_MS: u64 = 60_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuotaPolicy {
    pub read_per_minute: u32,
    pub write_per_minute: u32,
}

impl Default for QuotaPolicy {
    fn default() -> Self {
        Self {
            read_per_minute: 120,
            write_per_minute: 10,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuotaExceeded {
    pub retry_after_ms: u64,
}

/// A bucket holding up to `per_minute` calls and refilling continuously.
/// Credit is stored in units of 1/60000 of a call.
#[derive(Debug, Clone, Copy)]
pub struct TokenBucket {
    per_minute: u64,
    credit: u64,
    updated_ms: u64,
}

impl TokenBucket {
    pub fn new(per_minute: u32, now_ms: u64) -> Self {
        let per_minute = u64::from(per_minute);
        Self {
            per_minute,
            credit: per_minute * MINUTE_MS,
            updated_ms: now_ms,
        }
    }

    /// Takes one call from the bucket. Call this *before* forwarding, while
    /// holding the lock that owns the bucket.
    pub fn reserve(&mut self, now_ms: u64) -> Result<(), QuotaExceeded> {
        // A clock that steps backwards must not mint credit.
        let elapsed = now_ms.saturating_sub(self.updated_ms);
        self.updated_ms = self.updated_ms.max(now_ms);
        let capacity = self.per_minute * MINUTE_MS;
        self.credit = capacity.min(
            self.credit
                .saturating_add(elapsed.saturating_mul(self.per_minute)),
        );
        if self.credit >= MINUTE_MS {
            self.credit -= MINUTE_MS;
            return Ok(());
        }
        Err(QuotaExceeded {
            retry_after_ms: match self.per_minute {
                0 => u64::MAX,
                rate => (MINUTE_MS - self.credit).div_ceil(rate),
            },
        })
    }
}
