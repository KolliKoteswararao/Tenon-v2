//! Taint state and the two ordering barriers that stop a write from racing past
//! an untrusted read.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use serde::{Deserialize, Serialize};
use tokio::sync::{Notify, OwnedRwLockReadGuard, OwnedRwLockWriteGuard, RwLock};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum TaintState {
    Clean,
    Tainted,
}

#[derive(Debug, Default)]
struct Inner {
    in_flight_untrusted: AtomicUsize,
    tainted: AtomicBool,
    settled: Notify,
}

/// Per-session barrier. Clones share state.
///
/// The caller must call [`begin_untrusted`](Self::begin_untrusted) on the task
/// that reads requests, *before* spawning or forwarding, so that a write read
/// later is guaranteed to see the in-flight count.
#[derive(Debug, Clone, Default)]
pub struct TaintBarrier {
    inner: Arc<Inner>,
}

impl TaintBarrier {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn state(&self) -> TaintState {
        if self.inner.tainted.load(Ordering::SeqCst) {
            TaintState::Tainted
        } else {
            TaintState::Clean
        }
    }

    /// Taint is one-way for the life of a session.
    pub fn taint(&self) {
        self.inner.tainted.store(true, Ordering::SeqCst);
    }

    pub fn in_flight(&self) -> usize {
        self.inner.in_flight_untrusted.load(Ordering::SeqCst)
    }

    pub fn begin_untrusted(&self) -> UntrustedCall {
        self.inner
            .in_flight_untrusted
            .fetch_add(1, Ordering::SeqCst);
        UntrustedCall {
            inner: Arc::clone(&self.inner),
            resolved: false,
        }
    }

    /// Waits until no untrusted response is still unscanned, then returns the
    /// taint state that a write or shell call must be judged against.
    pub async fn wait_until_settled(&self) -> TaintState {
        loop {
            let notified = self.inner.settled.notified();
            tokio::pin!(notified);
            // Register before checking, or a wake-up between the check and the
            // await would be lost.
            notified.as_mut().enable();
            if self.in_flight() == 0 {
                return self.state();
            }
            notified.await;
        }
    }
}

/// One untrusted call in flight. Dropping it without reporting a result fails
/// closed: the session is treated as tainted.
#[derive(Debug)]
#[must_use = "dropping an unresolved untrusted call taints the session"]
pub struct UntrustedCall {
    inner: Arc<Inner>,
    resolved: bool,
}

impl UntrustedCall {
    /// The response has been scanned.
    pub fn scanned(mut self, found_untrusted_content: bool) {
        if found_untrusted_content {
            self.inner.tainted.store(true, Ordering::SeqCst);
        }
        self.resolved = true;
    }

    /// Nothing from the call will ever reach the model (it was never forwarded).
    pub fn discarded(mut self) {
        self.resolved = true;
    }
}

impl Drop for UntrustedCall {
    fn drop(&mut self) {
        // Taint is published before the count drops, so a waiter that sees zero
        // also sees the taint.
        if !self.resolved {
            self.inner.tainted.store(true, Ordering::SeqCst);
        }
        if self
            .inner
            .in_flight_untrusted
            .fetch_sub(1, Ordering::SeqCst)
            == 1
        {
            self.inner.settled.notify_waiters();
        }
    }
}

/// Strict write ordering: reads share, writes and taint transitions are
/// exclusive. Tokio's lock is fair, so a queued write is not starved and later
/// reads queue behind it.
#[derive(Debug, Clone, Default)]
pub struct OrderingBarrier {
    lock: Arc<RwLock<()>>,
}

impl OrderingBarrier {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn read(&self) -> OwnedRwLockReadGuard<()> {
        Arc::clone(&self.lock).read_owned().await
    }

    pub async fn write(&self) -> OwnedRwLockWriteGuard<()> {
        Arc::clone(&self.lock).write_owned().await
    }
}
