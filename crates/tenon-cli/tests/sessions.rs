//! Shield session expiry.

mod common;

use std::time::Duration;

use common::*;
use serde_json::json;
use tenon_protocol::now_ms;

#[tokio::test(flavor = "multi_thread")]
async fn expired_sessions_are_evicted_and_rejected() {
    let shield =
        deploy_with("session = { idle_timeout_secs = 3600, max_lifetime_secs = 7200 }").await;
    let session = shield.handshake().await;
    let message = call(1, "read_file", json!({"path": "a"}));
    assert_eq!(shield.request(&session, 1, &message).await.0, 200);
    assert_eq!(shield.shield.evict_expired(now_ms()), 0);
    assert_eq!(shield.shield.session_count(), 1);

    assert_eq!(shield.shield.evict_expired(now_ms() + 3_600_000), 1);
    assert_eq!(shield.shield.session_count(), 0);
    let (status, body) = shield.request(&session, 2, &message).await;
    assert_eq!(status, 401);
    assert!(body.contains("SESSION_UNKNOWN"), "{body}");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_reaper_frees_sessions_nobody_asks_about_again() {
    let shield = deploy_with("session = { idle_timeout_secs = 1, max_lifetime_secs = 7200 }").await;
    shield.handshake().await;
    assert_eq!(shield.shield.session_count(), 1);
    for _ in 0..50 {
        if shield.shield.session_count() == 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("the reaper never ran");
}
