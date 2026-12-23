//! 64-slot sliding anti-replay window (the IPsec/WireGuard scheme). Concurrent
//! requests may arrive out of order; each sequence number is accepted once.

pub const WINDOW: u64 = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ReplayError {
    #[error("sequence number 0 is reserved")]
    Zero,
    #[error("sequence {0} was already used")]
    Duplicate(u64),
    #[error("sequence {0} is older than the replay window")]
    TooOld(u64),
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReplayWindow {
    highest: u64,
    /// Bit `n` set means `highest - n` has been seen.
    seen: u64,
}

impl ReplayWindow {
    /// Accepts `seq` and records it, or says why not. State only changes on success.
    pub fn check_and_set(&mut self, seq: u64) -> Result<(), ReplayError> {
        if seq == 0 {
            return Err(ReplayError::Zero);
        }
        if seq > self.highest {
            let shift = seq - self.highest;
            self.seen = if shift >= WINDOW {
                0
            } else {
                self.seen << shift
            };
            self.seen |= 1;
            self.highest = seq;
            return Ok(());
        }
        let age = self.highest - seq;
        if age >= WINDOW {
            return Err(ReplayError::TooOld(seq));
        }
        let bit = 1u64 << age;
        if self.seen & bit != 0 {
            return Err(ReplayError::Duplicate(seq));
        }
        self.seen |= bit;
        Ok(())
    }

    pub fn highest(&self) -> u64 {
        self.highest
    }
}
