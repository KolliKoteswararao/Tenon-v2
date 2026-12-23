//! Server-side session state behind [`SessionStore`]. Every method is a single
//! atomic step, so a shared backend (Postgres) can implement the same contract
//! for multi-replica shields.

use std::collections::{BTreeSet, HashMap};
use std::sync::{Mutex, MutexGuard, PoisonError};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::MAX_SKEW_MS;
use crate::quota::{QuotaPolicy, TokenBucket};
use crate::replay::{ReplayError, ReplayWindow};
use crate::taint::TaintState;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    Read,
    Write,
    Shell,
    Network,
}

impl Scope {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::Shell => "shell",
            Self::Network => "network",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        [Self::Read, Self::Write, Self::Shell, Self::Network]
            .into_iter()
            .find(|scope| scope.as_str() == text)
    }
}

/// A handshake that has sent `SYN-ACK` and awaits `ACK`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingHandshake {
    pub session_id: String,
    pub client_id: String,
    pub server_nonce: String,
    pub lock_hash: String,
    pub tools: BTreeSet<String>,
    pub granted_scope: BTreeSet<Scope>,
    pub expires_ms: u64,
}

/// An established session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    pub session_id: String,
    pub client_id: String,
    pub lock_hash: String,
    /// Tools listed at handshake time. Nothing else may be called.
    pub tools: BTreeSet<String>,
    pub granted_scope: BTreeSet<Scope>,
    pub quarantined: BTreeSet<String>,
    pub taint: TaintState,
    pub expires_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StoreError {
    #[error("no such session")]
    SessionUnknown,
    #[error(transparent)]
    Replay(#[from] ReplayError),
    #[error("tool `{0}` was not listed at handshake")]
    UnlistedTool(String),
    #[error("tool `{0}` is quarantined after schema drift")]
    Quarantined(String),
    #[error("scope `{}` was not granted", .0.as_str())]
    ScopeDenied(Scope),
    #[error("quota exhausted, retry in {retry_after_ms} ms")]
    QuotaExceeded { retry_after_ms: u64 },
    #[error("nonce was already used")]
    NonceReused,
    #[error("session store backend failed: {0}")]
    Backend(String),
}

#[async_trait]
pub trait SessionStore: Send + Sync {
    /// Records a nonce, failing if this client already used it. `timestamp_ms`
    /// is the frame's own time; the entry may be forgotten once that time can
    /// no longer pass the skew check.
    async fn reserve_nonce(
        &self,
        client_id: &str,
        nonce: &str,
        timestamp_ms: u64,
        now_ms: u64,
    ) -> Result<(), StoreError>;

    async fn put_pending(&self, pending: PendingHandshake, now_ms: u64) -> Result<(), StoreError>;

    async fn pending(&self, session_id: &str, now_ms: u64) -> Result<PendingHandshake, StoreError>;

    /// Turns a pending handshake into a session. Succeeds at most once.
    async fn establish(
        &self,
        session_id: &str,
        quarantined: BTreeSet<String>,
        now_ms: u64,
    ) -> Result<Session, StoreError>;

    async fn session(&self, session_id: &str, now_ms: u64) -> Result<Session, StoreError>;

    /// Consumes `seq`, then checks the tool list, quarantine, scope and quota, all in one
    /// step. A refused request still burns its sequence number so it cannot be
    /// replayed once the quota refills.
    async fn admit(
        &self,
        session_id: &str,
        seq: u64,
        tool: Option<&str>,
        scope: Scope,
        now_ms: u64,
    ) -> Result<Session, StoreError>;

    async fn mark_tainted(&self, session_id: &str) -> Result<(), StoreError>;

    async fn quarantine(
        &self,
        session_id: &str,
        tools: &BTreeSet<String>,
    ) -> Result<(), StoreError>;

    /// Ends a session or pending handshake (`RST`).
    async fn remove(&self, session_id: &str) -> Result<(), StoreError>;
}

struct Entry {
    session: Session,
    /// When the client last made a request; lookups by the server don't count.
    last_used_ms: u64,
    window: ReplayWindow,
    reads: TokenBucket,
    writes: TokenBucket,
}

#[derive(Default)]
struct State {
    /// `(client_id, nonce)` to the time after which it may be forgotten.
    nonces: HashMap<(String, String), u64>,
    pending: HashMap<String, PendingHandshake>,
    sessions: HashMap<String, Entry>,
}

/// Single-process store. One mutex covers all state; no method awaits while
/// holding it.
pub struct InMemoryStore {
    state: Mutex<State>,
    quota: QuotaPolicy,
    session_ttl_ms: u64,
    idle_ms: u64,
}

impl InMemoryStore {
    pub const DEFAULT_SESSION_TTL_MS: u64 = 8 * 60 * 60 * 1000;

    pub fn new(quota: QuotaPolicy, session_ttl_ms: u64) -> Self {
        Self {
            state: Mutex::default(),
            quota,
            session_ttl_ms,
            idle_ms: u64::MAX,
        }
    }

    /// Also ends a session this long after its last request.
    pub fn with_idle_timeout(mut self, idle_ms: u64) -> Self {
        self.idle_ms = idle_ms;
        self
    }

    /// Whether state is held for `session_id`, expired or not.
    pub fn contains(&self, session_id: &str) -> bool {
        self.lock().sessions.contains_key(session_id)
    }

    /// Established sessions currently held.
    pub fn len(&self) -> usize {
        self.lock().sessions.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Frees everything that has expired, including replay windows, and returns
    /// the ids of the sessions removed. Lookups expire lazily on their own;
    /// this reclaims sessions nobody asks about again.
    pub fn reap(&self, now_ms: u64) -> Vec<String> {
        let mut state = self.lock();
        state
            .nonces
            .retain(|_, forget_after| *forget_after >= now_ms);
        state.pending.retain(|_, p| now_ms < p.expires_ms);
        let dead: Vec<String> = state
            .sessions
            .iter()
            .filter(|(_, entry)| self.expired(entry, now_ms))
            .map(|(id, _)| id.clone())
            .collect();
        for id in &dead {
            state.sessions.remove(id);
        }
        dead
    }

    fn expired(&self, entry: &Entry, now_ms: u64) -> bool {
        now_ms >= entry.session.expires_ms
            || now_ms.saturating_sub(entry.last_used_ms) >= self.idle_ms
    }

    /// The session, if it has not expired. An expired one is removed here.
    fn live<'a>(
        &self,
        state: &'a mut State,
        session_id: &str,
        now_ms: u64,
    ) -> Result<&'a mut Entry, StoreError> {
        if state
            .sessions
            .get(session_id)
            .is_some_and(|entry| self.expired(entry, now_ms))
        {
            state.sessions.remove(session_id);
        }
        state
            .sessions
            .get_mut(session_id)
            .ok_or(StoreError::SessionUnknown)
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        // Every mutation below leaves the maps consistent at each step, so a
        // poisoned lock is safe to reuse.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Default for InMemoryStore {
    fn default() -> Self {
        Self::new(QuotaPolicy::default(), Self::DEFAULT_SESSION_TTL_MS)
    }
}

#[async_trait]
impl SessionStore for InMemoryStore {
    async fn reserve_nonce(
        &self,
        client_id: &str,
        nonce: &str,
        timestamp_ms: u64,
        now_ms: u64,
    ) -> Result<(), StoreError> {
        let mut state = self.lock();
        state
            .nonces
            .retain(|_, forget_after| *forget_after >= now_ms);
        let key = (client_id.to_string(), nonce.to_string());
        if state.nonces.contains_key(&key) {
            return Err(StoreError::NonceReused);
        }
        state
            .nonces
            .insert(key, timestamp_ms.saturating_add(MAX_SKEW_MS));
        Ok(())
    }

    async fn put_pending(&self, pending: PendingHandshake, now_ms: u64) -> Result<(), StoreError> {
        let mut state = self.lock();
        state.pending.retain(|_, p| now_ms < p.expires_ms);
        state.sessions.retain(|_, e| !self.expired(e, now_ms));
        state.pending.insert(pending.session_id.clone(), pending);
        Ok(())
    }

    async fn pending(&self, session_id: &str, now_ms: u64) -> Result<PendingHandshake, StoreError> {
        self.lock()
            .pending
            .get(session_id)
            .filter(|p| now_ms < p.expires_ms)
            .cloned()
            .ok_or(StoreError::SessionUnknown)
    }

    async fn establish(
        &self,
        session_id: &str,
        quarantined: BTreeSet<String>,
        now_ms: u64,
    ) -> Result<Session, StoreError> {
        let mut state = self.lock();
        let pending = state
            .pending
            .remove(session_id)
            .filter(|p| now_ms < p.expires_ms)
            .ok_or(StoreError::SessionUnknown)?;
        let session = Session {
            session_id: pending.session_id.clone(),
            client_id: pending.client_id,
            lock_hash: pending.lock_hash,
            tools: pending.tools,
            granted_scope: pending.granted_scope,
            quarantined,
            taint: TaintState::Clean,
            expires_ms: now_ms.saturating_add(self.session_ttl_ms),
        };
        state.sessions.insert(
            pending.session_id,
            Entry {
                session: session.clone(),
                last_used_ms: now_ms,
                window: ReplayWindow::default(),
                reads: TokenBucket::new(self.quota.read_per_minute, now_ms),
                writes: TokenBucket::new(self.quota.write_per_minute, now_ms),
            },
        );
        Ok(session)
    }

    async fn session(&self, session_id: &str, now_ms: u64) -> Result<Session, StoreError> {
        self.live(&mut self.lock(), session_id, now_ms)
            .map(|entry| entry.session.clone())
    }

    async fn admit(
        &self,
        session_id: &str,
        seq: u64,
        tool: Option<&str>,
        scope: Scope,
        now_ms: u64,
    ) -> Result<Session, StoreError> {
        let mut state = self.lock();
        let entry = self.live(&mut state, session_id, now_ms)?;
        entry.window.check_and_set(seq)?;
        // Only a fresh sequence number restarts the idle clock.
        entry.last_used_ms = entry.last_used_ms.max(now_ms);
        if let Some(tool) = tool {
            if entry.session.quarantined.contains(tool) {
                return Err(StoreError::Quarantined(tool.to_string()));
            }
            if !entry.session.tools.contains(tool) {
                return Err(StoreError::UnlistedTool(tool.to_string()));
            }
        }
        if !entry.session.granted_scope.contains(&scope) {
            return Err(StoreError::ScopeDenied(scope));
        }
        let bucket = match scope {
            Scope::Read => &mut entry.reads,
            Scope::Write | Scope::Shell | Scope::Network => &mut entry.writes,
        };
        bucket
            .reserve(now_ms)
            .map_err(|e| StoreError::QuotaExceeded {
                retry_after_ms: e.retry_after_ms,
            })?;
        Ok(entry.session.clone())
    }

    async fn mark_tainted(&self, session_id: &str) -> Result<(), StoreError> {
        let mut state = self.lock();
        let entry = state
            .sessions
            .get_mut(session_id)
            .ok_or(StoreError::SessionUnknown)?;
        entry.session.taint = TaintState::Tainted;
        Ok(())
    }

    async fn quarantine(
        &self,
        session_id: &str,
        tools: &BTreeSet<String>,
    ) -> Result<(), StoreError> {
        let mut state = self.lock();
        let entry = state
            .sessions
            .get_mut(session_id)
            .ok_or(StoreError::SessionUnknown)?;
        entry.session.quarantined.extend(tools.iter().cloned());
        Ok(())
    }

    async fn remove(&self, session_id: &str) -> Result<(), StoreError> {
        let mut state = self.lock();
        let pending = state.pending.remove(session_id);
        let session = state.sessions.remove(session_id);
        if pending.is_none() && session.is_none() {
            return Err(StoreError::SessionUnknown);
        }
        Ok(())
    }
}
