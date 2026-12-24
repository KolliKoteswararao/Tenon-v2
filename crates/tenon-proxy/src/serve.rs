//! Client-facing ends of the engine: stdio and Streamable HTTP.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use futures_util::stream;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::{broadcast, mpsc, oneshot};

use crate::engine::Engine;
use crate::mcp;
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

/// Who a message from the server is for.
enum Waiter {
    /// A request with one answer.
    Once(oneshot::Sender<Value>),
    /// `subscriptions/listen`: its notifications, then its answer.
    Stream(mpsc::Sender<Value>),
}

struct Front {
    from_client: mpsc::Sender<Value>,
    waiting: Mutex<HashMap<String, Waiter>>,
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
            front.route(message).await;
        }
    });
    let app = Router::new()
        .route("/mcp", post(receive).get(events))
        .with_state(router_front);
    axum::serve(listener, app).await
}

impl Front {
    fn waiters(&self) -> std::sync::MutexGuard<'_, HashMap<String, Waiter>> {
        self.waiting.lock().unwrap_or_else(PoisonError::into_inner)
    }

    async fn route(&self, message: Value) {
        if let (Some(id), None) = (rpc::id(&message), rpc::method(&message)) {
            let waiter = self.waiters().remove(&id.to_string());
            match waiter {
                Some(Waiter::Once(waiter)) => drop(waiter.send(message)),
                Some(Waiter::Stream(stream)) => drop(stream.send(message).await),
                None => drop(self.pushed.send(message.to_string())),
            }
            return;
        }
        let subscription = &message["params"]["_meta"][mcp::META_SUBSCRIPTION];
        let stream = match self.waiters().get(&subscription.to_string()) {
            Some(Waiter::Stream(stream)) => Some(stream.clone()),
            _ => None,
        };
        match stream {
            // A reader that stopped reading loses notifications rather than
            // stalling every other request.
            Some(stream) => drop(stream.try_send(message)),
            None => drop(self.pushed.send(message.to_string())),
        }
    }
}

/// A stateless client cancels by closing the connection. Dropped while still
/// armed, this tells the engine, and so the server.
struct Abandon {
    front: Arc<Front>,
    id: Value,
    armed: bool,
}

impl Drop for Abandon {
    fn drop(&mut self) {
        if !self.armed || self.front.waiters().remove(&self.id.to_string()).is_none() {
            return;
        }
        let cancel = json!({"jsonrpc": "2.0", "method": "notifications/cancelled",
            "params": {"requestId": self.id}});
        let engine = self.front.from_client.clone();
        tokio::spawn(async move { drop(engine.send(cancel).await) });
    }
}

fn answered(reply: &Value, stateless: bool) -> Response {
    let status = match stateless {
        true => StatusCode::from_u16(mcp::status(reply)).unwrap_or(StatusCode::OK),
        false => StatusCode::OK,
    };
    (
        status,
        [(header::CONTENT_TYPE, "application/json")],
        reply.to_string(),
    )
        .into_response()
}

/// The response stream of one `subscriptions/listen`.
fn listening(messages: mpsc::Receiver<Value>, abandon: Abandon) -> Response {
    let updates = stream::unfold(
        (messages, abandon),
        |(mut messages, mut abandon)| async move {
            let message = messages.recv().await?;
            if message.get("method").is_none() {
                abandon.armed = false;
            }
            let event = Event::default().data(message.to_string());
            Some((
                Ok::<_, std::convert::Infallible>(event),
                (messages, abandon),
            ))
        },
    );
    Sse::new(updates)
        .keep_alive(KeepAlive::default())
        .into_response()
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
    let stateless = mcp::version(&message).is_some();
    let get = |name: &str| {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    };
    if let Some(reason) = mcp::mismatch(get, &message) {
        let id = rpc::id(&message).cloned().unwrap_or(Value::Null);
        let refused = rpc::error(&id, mcp::HEADER_MISMATCH, reason);
        return answered(&refused, true);
    }
    let id = match (rpc::id(&message), rpc::method(&message)) {
        (Some(id), Some(_)) => id.clone(),
        _ => {
            return match front.from_client.send(message).await {
                Ok(()) => StatusCode::ACCEPTED.into_response(),
                Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
            };
        }
    };
    let listen = stateless && rpc::method(&message) == Some(mcp::LISTEN);
    let (once, answer) = oneshot::channel();
    let (many, messages) = mpsc::channel(64);
    {
        let mut waiting = front.waiters();
        if waiting.contains_key(&id.to_string()) {
            return StatusCode::CONFLICT.into_response();
        }
        let waiter = match listen {
            true => Waiter::Stream(many),
            false => Waiter::Once(once),
        };
        waiting.insert(id.to_string(), waiter);
    }
    let mut abandon = Abandon {
        front: Arc::clone(&front),
        id,
        armed: false,
    };
    if front.from_client.send(message).await.is_err() {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    // An older client that drops the connection has not cancelled anything.
    abandon.armed = stateless;
    if listen {
        return listening(messages, abandon);
    }
    let reply = answer.await;
    abandon.armed = false;
    match reply {
        Ok(reply) => answered(&reply, stateless),
        Err(_) => StatusCode::BAD_GATEWAY.into_response(),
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
