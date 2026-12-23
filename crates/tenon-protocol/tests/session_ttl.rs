use std::collections::BTreeSet;

use tenon_protocol::quota::QuotaPolicy;
use tenon_protocol::store::{InMemoryStore, PendingHandshake, Scope, SessionStore, StoreError};

const IDLE: u64 = 30 * 60 * 1000;
const MAX: u64 = 2 * 60 * 60 * 1000;

async fn open(store: &InMemoryStore, id: &str, now: u64) {
    let pending = PendingHandshake {
        session_id: id.into(),
        client_id: "c".into(),
        server_nonce: "n".into(),
        lock_hash: "h".into(),
        tools: BTreeSet::new(),
        granted_scope: [Scope::Read].into(),
        expires_ms: now + 1000,
    };
    store.put_pending(pending, now).await.unwrap();
    store.establish(id, BTreeSet::new(), now).await.unwrap();
}

fn store() -> InMemoryStore {
    InMemoryStore::new(QuotaPolicy::default(), MAX).with_idle_timeout(IDLE)
}

#[tokio::test]
async fn an_idle_session_is_rejected_and_evicted_on_lookup() {
    let store = store();
    open(&store, "a", 0).await;
    store
        .admit("a", 1, None, Scope::Read, IDLE - 1)
        .await
        .unwrap();
    // The request above restarted the idle clock; a mere lookup does not.
    store.session("a", 2 * IDLE - 2).await.unwrap();
    assert_eq!(
        store.admit("a", 2, None, Scope::Read, 2 * IDLE - 1).await,
        Err(StoreError::SessionUnknown)
    );
    // Gone, not just hidden: a clock stepping back cannot revive it.
    assert_eq!(store.session("a", 0).await, Err(StoreError::SessionUnknown));
    assert_eq!(store.len(), 0);
}

#[tokio::test]
async fn activity_cannot_extend_a_session_past_its_maximum() {
    let store = store();
    open(&store, "a", 0).await;
    let mut seq = 0;
    for now in (0..MAX).step_by((IDLE / 2) as usize) {
        seq += 1;
        store.admit("a", seq, None, Scope::Read, now).await.unwrap();
    }
    assert_eq!(
        store.admit("a", seq + 1, None, Scope::Read, MAX).await,
        Err(StoreError::SessionUnknown)
    );
}

#[tokio::test]
async fn reaping_removes_only_what_has_expired() {
    let store = store();
    open(&store, "old", 0).await;
    open(&store, "new", IDLE - 1).await;
    assert_eq!(store.reap(IDLE), ["old"]);
    assert_eq!(store.len(), 1);
    assert!(store.reap(IDLE).is_empty());
    store.session("new", IDLE).await.unwrap();
}
