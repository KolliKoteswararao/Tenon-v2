//! The connection to the protected MCP server.

use std::collections::BTreeMap;
use std::time::Duration;

use futures_util::StreamExt;
use serde_json::{Value, json};
use tenon_proxy::config::expand;
use tenon_proxy::mcp::{self, ParamHeaders};
use tenon_proxy::rpc;
use tenon_proxy::sse::SseParser;

pub const MCP_SESSION: &str = "mcp-session-id";
pub const MCP_VERSION: &str = "mcp-protocol-version";
const PROTOCOL: &str = "2025-06-18";

pub struct Upstream {
    client: reqwest::Client,
    url: String,
    headers: BTreeMap<String, String>,
}

impl Upstream {
    pub fn new(url: &str, headers: &BTreeMap<String, String>) -> Result<Self, reqwest::Error> {
        Ok(Self {
            client: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .connect_timeout(Duration::from_secs(10))
                .build()?,
            url: url.to_string(),
            headers: headers
                .iter()
                .map(|(k, v)| (k.clone(), expand(v)))
                .collect(),
        })
    }

    pub fn request(&self, method: reqwest::Method) -> reqwest::RequestBuilder {
        let mut request = self
            .client
            .request(method, &self.url)
            .header("accept", "application/json, text/event-stream");
        for (name, value) in &self.headers {
            request = request.header(name, value);
        }
        request
    }

    pub fn post(&self, message: &Value) -> reqwest::RequestBuilder {
        self.request(reqwest::Method::POST)
            .header("content-type", "application/json")
            .body(message.to_string())
    }

    /// Sends one request of the shield's own and waits for its answer.
    async fn call(
        &self,
        session: Option<&str>,
        message: &Value,
        patience: Duration,
    ) -> Result<(Value, Option<String>), String> {
        let mut request = self.post(message);
        let stateless = mcp::headers(message, &ParamHeaders::default());
        if stateless.is_empty() {
            request = request.header(MCP_VERSION, PROTOCOL);
        }
        for (name, value) in stateless {
            request = request.header(name, value);
        }
        if let Some(session) = session {
            request = request.header(MCP_SESSION, session);
        }
        let response = request
            .timeout(patience)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        let session = response
            .headers()
            .get(MCP_SESSION)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let streamed = response
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.starts_with("text/event-stream"));
        let Some(id) = rpc::id(message) else {
            return Ok((Value::Null, session));
        };
        if !streamed {
            let text = response.text().await.map_err(|e| e.to_string())?;
            let reply = serde_json::from_str(&text).map_err(|_| format!("not JSON: {text}"))?;
            return Ok((reply, session));
        }
        let mut parser = SseParser::default();
        let mut body = response.bytes_stream();
        while let Some(chunk) = body.next().await {
            let chunk = chunk.map_err(|e| e.to_string())?;
            for data in parser.push(&chunk).map_err(str::to_string)? {
                if let Ok(reply) = serde_json::from_str::<Value>(&data)
                    && reply.get("id") == Some(id)
                    && reply.get("method").is_none()
                {
                    return Ok((reply, session));
                }
            }
        }
        Err("the stream ended without an answer".into())
    }

    /// `_meta` for the shield's own requests if the server is stateless,
    /// found by asking with `server/discover` as the specification says.
    async fn probe(&self) -> Result<Option<Value>, String> {
        let meta = json!({mcp::META_VERSION: mcp::STATELESS, mcp::META_CAPABILITIES: {},
            mcp::META_CLIENT: {"name": "tenon-shield", "version": env!("CARGO_PKG_VERSION")}});
        let request = json!({"jsonrpc": "2.0", "id": format!("{}discover", rpc::INTERNAL_ID),
            "method": mcp::DISCOVER, "params": {"_meta": meta}});
        match self.call(None, &request, Duration::from_secs(10)).await {
            Ok((reply, _)) if mcp::discovered(&reply) => Ok(Some(meta)),
            Ok((reply, _)) if mcp::modern_error(&reply) => {
                Err(format!("server/discover failed: {}", reply["error"]))
            }
            // An older server refuses in one of many ways. If it is simply
            // unreachable, `initialize` will say so.
            _ => Ok(None),
        }
    }

    /// Every tool the server currently lists, all pages.
    pub async fn list_tools(&self) -> Result<Vec<Value>, String> {
        let id = |n: usize| format!("{}{n}", rpc::INTERNAL_ID);
        let patience = Duration::from_secs(30);
        let meta = self.probe().await?;
        let mut session = None;
        if meta.is_none() {
            let hello = json!({"jsonrpc": "2.0", "id": id(0), "method": "initialize", "params": {
                "protocolVersion": PROTOCOL, "capabilities": {},
                "clientInfo": {"name": "tenon-shield", "version": env!("CARGO_PKG_VERSION")}}});
            session = self.call(None, &hello, patience).await?.1;
            let ready = json!({"jsonrpc": "2.0", "method": "notifications/initialized"});
            self.call(session.as_deref(), &ready, patience).await?;
        }
        let session = session.as_deref();

        let mut tools = Vec::new();
        let mut cursor: Option<Value> = None;
        for page in 1..=100 {
            let mut params = cursor.take().map_or(json!({}), |c| json!({"cursor": c}));
            if let Some(meta) = &meta {
                params["_meta"] = meta.clone();
            }
            let list =
                json!({"jsonrpc": "2.0", "id": id(page), "method": "tools/list", "params": params});
            let (reply, _) = self.call(session, &list, patience).await?;
            let found = reply["result"]["tools"]
                .as_array()
                .ok_or_else(|| format!("tools/list failed: {}", reply["error"]["message"]))?;
            tools.extend(found.iter().cloned());
            match reply["result"].get("nextCursor") {
                Some(next) if !next.is_null() => cursor = Some(next.clone()),
                _ => {
                    if let Some(session) = session {
                        let end = self.request(reqwest::Method::DELETE);
                        let _ = end.header(MCP_SESSION, session).send().await;
                    }
                    return Ok(tools);
                }
            }
        }
        Err("tools/list has too many pages".into())
    }
}
