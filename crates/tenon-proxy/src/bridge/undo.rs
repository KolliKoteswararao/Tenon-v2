//! `GET /history` and `POST /undo`, and how an inverse call reaches the proxy
//! that is connected to its server.
//!
//! Both routes need the bearer secret. The port belongs to one proxy, so a
//! sibling that wraps another server is handed its inverse calls in the answer
//! to its signed heartbeat, and signs the outcome it sends back.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};
use std::time::{Duration, Instant};

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tenon_recourse::rollback::{
    Call, Executed, Report, Request, RollbackError, Selector, rollback,
};
use tenon_recourse::wal::Journal;
use tokio::sync::{mpsc, oneshot};

use super::{ASK, Bridge, nonce, signed, verified};

/// A sibling that has not been heard from for this long is not connected.
const PRESENT: Duration = Duration::from_secs(3);
/// How long a sibling has to make an inverse call and say how it went.
const RELAYED: Duration = Duration::from_secs(200);
const HISTORY_LIMIT: usize = 500;

/// An inverse call for this proxy's server.
pub struct Compensation {
    pub call: Call,
    pub reply: oneshot::Sender<Executed>,
}

#[derive(Clone)]
struct Service {
    journal: Journal,
    server: String,
    local: mpsc::Sender<Compensation>,
}

#[derive(Default)]
struct Sibling {
    seen: Option<Instant>,
    queued: Vec<Queued>,
}

#[derive(Serialize, Deserialize)]
struct Queued {
    id: String,
    call: Call,
}

#[derive(Serialize, Deserialize)]
struct Finished {
    id: String,
    executed: Executed,
}

#[derive(Default)]
pub(super) struct UndoState {
    service: RwLock<Option<Service>>,
    /// Hub only: relaying proxies by the server each one wraps.
    siblings: Mutex<HashMap<String, Sibling>>,
    waiting: Mutex<HashMap<String, oneshot::Sender<Executed>>>,
}

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl UndoState {
    fn service(&self) -> Option<Service> {
        self.service
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// What a relay's heartbeat says about itself.
    pub(super) fn heartbeat(&self) -> Value {
        self.service()
            .map_or(Value::Null, |s| json!({"server": s.server}))
    }

    /// Notes a relay that is present, and hands it what it has to do.
    fn greet(&self, server: &str) -> Vec<Queued> {
        let mut siblings = locked(&self.siblings);
        let sibling = siblings.entry(server.to_string()).or_default();
        sibling.seen = Some(Instant::now());
        std::mem::take(&mut sibling.queued)
    }
}

impl Bridge {
    /// Lets this proxy answer for the workspace's undo log, and make inverse
    /// calls to `server` through `local`.
    pub fn serve_undo(&self, journal: Journal, server: &str, local: mpsc::Sender<Compensation>) {
        *self
            .shared
            .undo
            .service
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Some(Service {
            journal,
            server: server.to_string(),
            local,
        });
    }

    /// Makes an inverse call through whichever proxy is connected to its server.
    async fn compensate(self: Arc<Self>, call: Call) -> Executed {
        let undo = &self.shared.undo;
        if let Some(service) = undo.service()
            && service.server == call.server
        {
            return here(&service.local, call).await;
        }
        let Ok(id) = nonce() else {
            return Executed::Unreachable;
        };
        let (answer, waiting) = oneshot::channel();
        {
            let mut siblings = locked(&undo.siblings);
            let Some(sibling) = siblings
                .get_mut(&call.server)
                .filter(|s| s.seen.is_some_and(|at| at.elapsed() < PRESENT))
            else {
                return Executed::Unreachable;
            };
            locked(&undo.waiting).insert(id.clone(), answer);
            sibling.queued.push(Queued {
                id: id.clone(),
                call,
            });
        }
        match tokio::time::timeout(RELAYED, waiting).await {
            Ok(Ok(executed)) => executed,
            _ => {
                locked(&undo.waiting).remove(&id);
                Executed::Failed(
                    "the proxy for this server did not answer; check it before trying again".into(),
                )
            }
        }
    }

    /// A relay makes the calls the hub handed it, and reports each one.
    pub(super) fn run_handed(
        self: &Arc<Self>,
        state: &Value,
        client: &reqwest::Client,
        address: std::net::SocketAddr,
    ) {
        let Some(service) = self.shared.undo.service() else {
            return;
        };
        let handed: Vec<Queued> =
            serde_json::from_value(state["compensate"].clone()).unwrap_or_default();
        for Queued { id, call } in handed {
            // Only ever a call for the server this proxy itself wraps.
            if call.server != service.server {
                continue;
            }
            let bridge = Arc::clone(self);
            let client = client.clone();
            let local = service.local.clone();
            tokio::spawn(async move {
                let executed = here(&local, call).await;
                let body = json!(Finished { id, executed });
                let _ = bridge
                    .ask(&client, address, "/relay/compensated", &body, ASK)
                    .await;
            });
        }
    }
}

async fn here(local: &mpsc::Sender<Compensation>, call: Call) -> Executed {
    let (reply, waiting) = oneshot::channel();
    if local.send(Compensation { call, reply }).await.is_err() {
        return Executed::Unreachable;
    }
    waiting.await.unwrap_or(Executed::Unreachable)
}

/// The relay's heartbeat: taint one way, inverse calls the other.
pub(super) async fn relay_state(
    State(bridge): State<Arc<Bridge>>,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    match verified(&bridge, &uri, &headers, &body) {
        Ok(key) => {
            let tainted = bridge
                .shared
                .tainted
                .load(std::sync::atomic::Ordering::SeqCst);
            let said: Value = serde_json::from_slice(&body).unwrap_or_default();
            let mut state = json!({"workspace_tainted": tainted});
            if let Some(server) = said["server"].as_str() {
                state["compensate"] = json!(bridge.shared.undo.greet(server));
            }
            signed(key, state.to_string())
        }
        Err(status) => status.into_response(),
    }
}

pub(super) async fn relay_compensated(
    State(bridge): State<Arc<Bridge>>,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    match verified(&bridge, &uri, &headers, &body) {
        Ok(key) => {
            if let Ok(done) = serde_json::from_slice::<Finished>(&body)
                && let Some(waiting) = locked(&bridge.shared.undo.waiting).remove(&done.id)
            {
                let _ = waiting.send(done.executed);
            }
            signed(key, String::new())
        }
        Err(status) => status.into_response(),
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct UndoBody {
    receipt: Option<String>,
    session: Option<String>,
    last: Option<usize>,
    dry_run: bool,
    force: bool,
}

impl UndoBody {
    /// At most one selector; none means the newest call.
    fn request(self) -> Option<Request> {
        let selector = match (self.receipt, self.session, self.last) {
            (Some(receipt), None, None) => Selector::Receipt(receipt),
            (None, Some(session), None) => Selector::Session(session),
            (None, None, last) => Selector::Last(last.unwrap_or(1)),
            _ => return None,
        };
        Some(Request {
            selector,
            dry_run: self.dry_run,
            force: self.force,
        })
    }
}

fn problem(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({"error": message}))).into_response()
}

pub(super) async fn undo(
    State(bridge): State<Arc<Bridge>>,
    Json(body): Json<UndoBody>,
) -> Response {
    let Some(service) = bridge.shared.undo.service() else {
        return problem(StatusCode::SERVICE_UNAVAILABLE, "undo is not enabled");
    };
    let Some(request) = body.request() else {
        return problem(
            StatusCode::BAD_REQUEST,
            "give at most one of receipt, session and last",
        );
    };
    let dry_run = request.dry_run;
    let caller = Arc::clone(&bridge);
    let result = rollback(&service.journal, request, move |call| {
        Arc::clone(&caller).compensate(call)
    })
    .await;
    match result {
        Ok(report) => {
            if !dry_run {
                let _ = bridge
                    .events
                    .send(json!({"type": "undo", "items": report.items}).to_string());
            }
            answer(&report)
        }
        Err(RollbackError::Wal(error)) => {
            problem(StatusCode::INTERNAL_SERVER_ERROR, &error.to_string())
        }
        Err(error) => problem(StatusCode::BAD_REQUEST, &error.to_string()),
    }
}

fn answer(report: &Report) -> Response {
    let status = match report.conflicted() {
        true => StatusCode::CONFLICT,
        false => StatusCode::OK,
    };
    (status, Json(report)).into_response()
}

#[derive(Deserialize)]
pub(super) struct Page {
    session: Option<String>,
    limit: Option<usize>,
}

pub(super) async fn history(
    State(bridge): State<Arc<Bridge>>,
    Query(page): Query<Page>,
) -> Response {
    let Some(service) = bridge.shared.undo.service() else {
        return problem(StatusCode::SERVICE_UNAVAILABLE, "undo is not enabled");
    };
    let limit = page.limit.unwrap_or(50).min(HISTORY_LIMIT);
    match service
        .journal
        .history(page.session.as_deref(), limit)
        .await
    {
        Ok(entries) => Json(json!({"entries": entries})).into_response(),
        Err(error) => problem(StatusCode::INTERNAL_SERVER_ERROR, &error.to_string()),
    }
}
