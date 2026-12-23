//! 2026-12-23 audit, H9: strangers cannot grow the receipt database.

use std::sync::Arc;

use tenon_protocol::crypto::{KeyRing, Keypair};
use tenon_protocol::receipt::verify_chain;
use tenon_shield::{Shield, ShieldConfig};

#[tokio::test]
async fn unauthenticated_spam_writes_a_bounded_number_of_receipts() {
    let data = tempfile::tempdir().unwrap();
    let receipts = data.path().join("receipts.db");
    let keypair = Keypair::generate().unwrap();
    let public = keypair.public_key();
    let config = ShieldConfig {
        receipts: receipts.clone(),
        ..ShieldConfig::default()
    };
    let shield = Shield::new(config, keypair).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/mcp", listener.local_addr().unwrap());
    tokio::spawn(Arc::clone(&shield).serve(listener));

    let client = reqwest::Client::new();
    let mut statuses = Vec::new();
    for i in 0..200 {
        let mut request = client.post(&url).body("{}");
        if i % 2 == 0 {
            request = request.header("x-tenon-session-id", "made-up");
        }
        statuses.push(request.send().await.unwrap().status().as_u16());
    }
    assert_eq!(statuses[0], 401);
    assert_eq!(statuses[199], 429);
    // Past the limit a proxy still gets the signed word it needs to start a
    // new session; only the receipt is skipped.
    let last = client
        .post(&url)
        .header("x-tenon-session-id", "made-up")
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(last.status().as_u16(), 429);
    assert!(last.text().await.unwrap().contains("signature"));

    let chain = verify_chain(&receipts, &KeyRing::new(public), None).unwrap();
    assert!((1..=40).contains(&chain.len()), "{}", chain.len());
}
