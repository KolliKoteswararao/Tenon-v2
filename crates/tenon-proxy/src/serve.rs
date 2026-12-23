//! Client-facing ends of the engine: stdio and Streamable HTTP.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::sse::{Event, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use futures_util::stream;
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::{broadcast, mpsc, oneshot};

use crate::engine::Engine;
use crate::rpc;

/// Runs until the client closes stdin. All output goes through one writer task.
pub async fn stdio(engine: Engine) -> std::io::Result<()> {
    let Engine {
        from_client,
        mut to_client,
        ..
    } = engine;
    let writer = tokio::spawn(async move {
        let mut out = tokio::io::stdout();
        while let Some(message) = to_client.recv().await {
            let mut line = message.to_string();
            line.push('\n');
            out.write_all(line.as_bytes()).await?;
            out.flush().await?;
        }
        Ok::<_, std::io::Error>(())
    });
    let mut lines = BufReader::new(tokio::io::stdin()).split(b'\n');
    while let Some(line) = lines.next_segment().await? {
        match serde_json::from_slice::<Value>(&line) {
            Ok(message) if message.is_object() => {
                if from_client.send(message).await.is_err() {
                    break;
                }
            }
            _ => eprintln!("tenon: dropped a line from the client that is not JSON-RPC"),
        }
    }
    drop(from_client);
    // Give answers already on their way a moment to be written.
    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), writer).await;
    Ok(())
}

struct Front {
    from_client: mpsc::Sender<Value>,
    waiting: Mutex<HashMap<String, oneshot::Sender<Value>>>,
    pushed: broadcast::Sender<String>,
    port: u16,
}

/// A local Streamable HTTP endpoint at `/mcp` for agents that do not use stdio.
/// One listener is one session.
pub async fn http(engine: Engine, listener: tokio::net::TcpListener) -> std::io::Result<()> {
    let address = listener.local_addr()?;
    if !address.ip().is_loopback() {
        return Err(std::io::Error::other(
            "--listen only binds loopback addresses",
        ));
    }
    let Engine {
        from_client,
        mut to_client,
        ..
    } = engine;
    let front = Arc::new(Front {
        from_client,
        waiting: Mutex::default(),
        pushed: broadcast::channel(256).0,
        port: address.port(),
    });
    let router_front = Arc::clone(&front);
    tokio::spawn(async move {
        while let Some(message) = to_client.recv().await {
            let waiter = match (rpc::id(&message), rpc::method(&message)) {
                (Some(id), None) => front
                    .waiting
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(&id.to_string()),
                _ => None,
            };
            match waiter {
                Some(waiter) => {
                    let _ = waiter.send(message);
                }
                None => {
                    let _ = front.pushed.send(message.to_string());
                }
            }
        }
    });
    let app = Router::new()
        .route("/mcp", post(receive).get(events))
        .with_state(router_front);
    axum::serve(listener, app).await
}

/// Only local programs: no web origin, and no rebound hostname.
fn local_only(headers: &HeaderMap, port: u16) -> bool {
    let host = headers.get(header::HOST).and_then(|h| h.to_str().ok());
    !headers.contains_key(header::ORIGIN)
        && host
            .is_some_and(|h| h == format!("127.0.0.1:{port}") || h == format!("localhost:{port}"))
}

async fn receive(State(front): State<Arc<Front>>, headers: HeaderMap, body: Bytes) -> Response {
    if !local_only(&headers, front.port) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Ok(message) = serde_json::from_slice::<Value>(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    if !message.is_object() {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let answer = match (rpc::id(&message), rpc::method(&message)) {
        (Some(id), Some(_)) => {
            let (sender, receiver) = oneshot::channel();
            let mut waiting = front.waiting.lock().unwrap_or_else(PoisonError::into_inner);
            if waiting.contains_key(&id.to_string()) {
                return StatusCode::CONFLICT.into_response();
            }
            waiting.insert(id.to_string(), sender);
            Some(receiver)
        }
        _ => None,
    };
    if front.from_client.send(message).await.is_err() {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    match answer {
        None => StatusCode::ACCEPTED.into_response(),
        Some(receiver) => match receiver.await {
            Ok(reply) => (
                [(header::CONTENT_TYPE, "application/json")],
                reply.to_string(),
            )
                .into_response(),
            Err(_) => StatusCode::BAD_GATEWAY.into_response(),
        },
    }
}

async fn events(State(front): State<Arc<Front>>, headers: HeaderMap) -> Response {
    if !local_only(&headers, front.port) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let updates = stream::unfold(front.pushed.subscribe(), |mut updates| async move {
        loop {
            match updates.recv().await {
                Ok(data) => {
                    let event = Ok::<_, std::convert::Infallible>(Event::default().data(data));
                    return Some((event, updates));
                }
                Err(broadcast::error::RecvError::Lagged(_)) => {}
                Err(broadcast::error::RecvError::Closed) => return None,
            }
        }
    });
    Sse::new(updates).into_response()
}
