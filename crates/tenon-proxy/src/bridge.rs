//! The local live bridge: `GET /health`, `GET /ws`, `POST /decisions/{id}`.
//!
//! Only this machine can reach it. A web page can too, so `Host` is checked
//! against DNS rebinding and any `Origin` must be on the allowlist.

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Request, State};
use axum::http::{Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::{broadcast, oneshot};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    ApproveOnce,
    KillSession,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HoldOutcome {
    Approved,
    Killed,
    TimedOut,
    /// There is nowhere to ask.
    NoApprover,
}

struct Pending {
    event: String,
    answer: oneshot::Sender<Action>,
}

#[derive(Default)]
struct Shared {
    holds: Mutex<HashMap<String, Pending>>,
    origins: Vec<String>,
}

enum Kind {
    /// This process owns the port.
    Server(SocketAddr),
    /// Another `tenon proxy` owns it; send through that one.
    Relay(reqwest::Client, String),
    Off,
}

pub struct Bridge {
    shared: Arc<Shared>,
    events: broadcast::Sender<String>,
    kind: Kind,
}

impl Bridge {
    /// No listener: every `HOLD` is refused.
    pub fn disabled() -> Arc<Self> {
        Arc::new(Self {
            shared: Arc::default(),
            events: broadcast::channel(16).0,
            kind: Kind::Off,
        })
    }

    /// Binds `address`, or relays to the proxy already listening there.
    pub async fn start(address: SocketAddr, origins: Vec<String>) -> std::io::Result<Arc<Self>> {
        if !address.ip().is_loopback() {
            return Err(std::io::Error::other(
                "the bridge only binds loopback addresses",
            ));
        }
        let shared = Arc::new(Shared {
            holds: Mutex::default(),
            origins,
        });
        let events = broadcast::channel(1024).0;
        let listener = match tokio::net::TcpListener::bind(address).await {
            Ok(listener) => listener,
            Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => {
                let client = reqwest::Client::builder()
                    .no_proxy()
                    .build()
                    .map_err(std::io::Error::other)?;
                let base = format!("http://{address}");
                let health: Result<String, _> = async {
                    client
                        .get(format!("{base}/health"))
                        .send()
                        .await?
                        .text()
                        .await
                }
                .await;
                if !health.is_ok_and(|body| body.contains("tenon-proxy")) {
                    return Err(error);
                }
                return Ok(Arc::new(Self {
                    shared,
                    events,
                    kind: Kind::Relay(client, base),
                }));
            }
            Err(error) => return Err(error),
        };
        let address = listener.local_addr()?;
        let bridge = Arc::new(Self {
            shared,
            events,
            kind: Kind::Server(address),
        });
        let app = router(Arc::clone(&bridge));
        tokio::spawn(async move {
            if let Err(error) = axum::serve(listener, app).await {
                eprintln!("tenon: bridge stopped: {error}");
            }
        });
        Ok(bridge)
    }

    pub fn address(&self) -> Option<SocketAddr> {
        match self.kind {
            Kind::Server(address) => Some(address),
            _ => None,
        }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<String> {
        self.events.subscribe()
    }

    pub fn emit(&self, event: Value) {
        if let Kind::Relay(client, base) = &self.kind {
            let request = client
                .post(format!("{base}/relay/events"))
                .json_body(&event);
            tokio::spawn(async move {
                let _ = request.send().await;
            });
        }
        let _ = self.events.send(event.to_string());
    }

    /// Ids of the calls waiting for a person.
    pub fn pending(&self) -> Vec<String> {
        self.holds().keys().cloned().collect()
    }

    fn holds(&self) -> std::sync::MutexGuard<'_, HashMap<String, Pending>> {
        self.shared
            .holds
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Answers a waiting call. False if there is none by that id.
    pub fn decide(&self, request_id: &str, action: Action) -> bool {
        match self.holds().remove(request_id) {
            Some(pending) => pending.answer.send(action).is_ok(),
            None => false,
        }
    }

    /// Publishes `event` and waits for the answer. `event.request_id` must be
    /// unguessable.
    pub async fn hold(&self, request_id: &str, event: Value, timeout: Duration) -> HoldOutcome {
        let outcome = |action| match action {
            Action::ApproveOnce => HoldOutcome::Approved,
            Action::KillSession => HoldOutcome::Killed,
        };
        match &self.kind {
            Kind::Off => HoldOutcome::NoApprover,
            Kind::Relay(client, base) => {
                let request = client
                    .post(format!("{base}/relay/holds"))
                    .timeout(timeout)
                    .json_body(&event);
                let answer = async {
                    let text = request.send().await?.error_for_status()?.text().await?;
                    Ok::<_, reqwest::Error>(serde_json::from_str::<Decision>(&text).ok())
                };
                match answer.await {
                    Ok(Some(decision)) => outcome(decision.action),
                    Err(error) if error.is_timeout() => HoldOutcome::TimedOut,
                    _ => HoldOutcome::NoApprover,
                }
            }
            Kind::Server(address) => {
                eprintln!(
                    "tenon: HOLD {request_id}. Approve in the dashboard, or POST {{\"action\":\"approve_once\"}} (or \"kill_session\") to http://{address}/decisions/{request_id}"
                );
                let (answer, waiting) = oneshot::channel();
                let text = event.to_string();
                self.holds().insert(
                    request_id.to_string(),
                    Pending {
                        event: text.clone(),
                        answer,
                    },
                );
                let _ = self.events.send(text);
                // Dropped on every way out, including a relaying proxy hanging up.
                let mut open = OpenHold {
                    bridge: self,
                    id: request_id,
                    outcome: "abandoned",
                };
                let result = tokio::time::timeout(timeout, waiting).await;
                let (answer, word) = match result {
                    Ok(Ok(Action::ApproveOnce)) => (HoldOutcome::Approved, "approved"),
                    Ok(Ok(Action::KillSession)) => (HoldOutcome::Killed, "killed"),
                    _ => (HoldOutcome::TimedOut, "timed_out"),
                };
                open.outcome = word;
                answer
            }
        }
    }
}

/// A question on screen. Dropping it takes it down for every watcher.
struct OpenHold<'a> {
    bridge: &'a Bridge,
    id: &'a str,
    outcome: &'static str,
}

impl Drop for OpenHold<'_> {
    fn drop(&mut self) {
        self.bridge.holds().remove(self.id);
        let event =
            json!({"type": "hold_resolved", "request_id": self.id, "outcome": self.outcome});
        let _ = self.bridge.events.send(event.to_string());
    }
}

trait JsonBody {
    fn json_body(self, value: &Value) -> Self;
}

impl JsonBody for reqwest::RequestBuilder {
    fn json_body(self, value: &Value) -> Self {
        self.header(header::CONTENT_TYPE.as_str(), "application/json")
            .body(value.to_string())
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct Decision {
    action: Action,
}

async fn guard(State(bridge): State<Arc<Bridge>>, request: Request, next: Next) -> Response {
    let port = bridge.address().map_or(0, |a| a.port());
    // Read everything now: a borrowed request cannot be held across an await.
    let header_text = |name: header::HeaderName, request: &Request| {
        let value = request.headers().get(name);
        value.and_then(|v| v.to_str().ok()).map(str::to_string)
    };
    let host = header_text(header::HOST, &request);
    let origin = header_text(header::ORIGIN, &request);
    let host_ok = host.is_some_and(|h| {
        [
            format!("127.0.0.1:{port}"),
            format!("localhost:{port}"),
            format!("[::1]:{port}"),
        ]
        .contains(&h)
    });
    let relay = request.uri().path().starts_with("/relay/");
    let origin_ok = origin
        .as_ref()
        .is_none_or(|o| !relay && bridge.shared.origins.contains(o));
    if !host_ok || !origin_ok {
        return StatusCode::FORBIDDEN.into_response();
    }
    let mut response = if request.method() == Method::OPTIONS {
        (
            StatusCode::NO_CONTENT,
            [
                (header::ACCESS_CONTROL_ALLOW_METHODS, "GET, POST"),
                (header::ACCESS_CONTROL_ALLOW_HEADERS, "content-type"),
            ],
        )
            .into_response()
    } else {
        next.run(request).await
    };
    if let Some(origin) = origin
        && let Ok(value) = origin.parse()
    {
        response
            .headers_mut()
            .insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, value);
    }
    response
}

fn router(bridge: Arc<Bridge>) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/ws", get(upgrade))
        .route("/decisions/{request_id}", post(decide))
        .route("/relay/events", post(relay_event))
        .route("/relay/holds", post(relay_hold))
        .layer(middleware::from_fn_with_state(Arc::clone(&bridge), guard))
        .with_state(bridge)
}

async fn health(State(bridge): State<Arc<Bridge>>) -> Json<Value> {
    Json(json!({"status": "ok", "service": "tenon-proxy", "pending_holds": bridge.pending().len()}))
}

async fn decide(
    State(bridge): State<Arc<Bridge>>,
    Path(request_id): Path<String>,
    Json(decision): Json<Decision>,
) -> StatusCode {
    if bridge.decide(&request_id, decision.action) {
        StatusCode::NO_CONTENT
    } else {
        StatusCode::NOT_FOUND
    }
}

async fn relay_event(State(bridge): State<Arc<Bridge>>, Json(event): Json<Value>) -> StatusCode {
    let _ = bridge.events.send(event.to_string());
    StatusCode::NO_CONTENT
}

async fn relay_hold(
    State(bridge): State<Arc<Bridge>>,
    Json(event): Json<BTreeMap<String, Value>>,
) -> Response {
    let Some(id) = event
        .get("request_id")
        .and_then(Value::as_str)
        .map(str::to_string)
    else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let event = json!(event);
    let action = match bridge.hold(&id, event, Duration::from_secs(3600)).await {
        HoldOutcome::Approved => Action::ApproveOnce,
        HoldOutcome::Killed => Action::KillSession,
        _ => return StatusCode::REQUEST_TIMEOUT.into_response(),
    };
    Json(Decision { action }).into_response()
}

async fn upgrade(State(bridge): State<Arc<Bridge>>, socket: WebSocketUpgrade) -> Response {
    socket.on_upgrade(move |socket| stream(bridge, socket))
}

async fn stream(bridge: Arc<Bridge>, mut socket: WebSocket) {
    let mut events = bridge.subscribe();
    let waiting: Vec<String> = bridge.holds().values().map(|p| p.event.clone()).collect();
    for event in waiting {
        if socket.send(Message::Text(event.into())).await.is_err() {
            return;
        }
    }
    loop {
        tokio::select! {
            event = events.recv() => match event {
                Ok(event) => {
                    if socket.send(Message::Text(event.into())).await.is_err() {
                        return;
                    }
                }
                Err(broadcast::error::RecvError::Lagged(_)) => {}
                Err(broadcast::error::RecvError::Closed) => return,
            },
            incoming = socket.recv() => {
                if !matches!(incoming, Some(Ok(_))) {
                    return;
                }
            }
        }
    }
}
