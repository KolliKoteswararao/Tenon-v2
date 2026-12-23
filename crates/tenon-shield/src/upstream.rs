//! The connection to the protected MCP server.

use std::collections::BTreeMap;
use std::time::Duration;

use futures_util::StreamExt;
use serde_json::{Value, json};
use tenon_proxy::config::expand;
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

    /// Sends one request in the shield's own session and waits for its answer.
    async fn call(
        &self,
        session: Option<&str>,
        message: &Value,
    ) -> Result<(Value, Option<String>), String> {
        let mut request = self.post(message).header(MCP_VERSION, PROTOCOL);
        if let Some(session) = session {
            request = request.header(MCP_SESSION, session);
        }
        let response = request
            .timeout(Duration::from_secs(30))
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

    /// Every tool the server currently lists, all pages.
    pub async fn list_tools(&self) -> Result<Vec<Value>, String> {
        let id = |n: usize| format!("{}{n}", rpc::INTERNAL_ID);
        let hello = json!({"jsonrpc": "2.0", "id": id(0), "method": "initialize", "params": {
            "protocolVersion": PROTOCOL, "capabilities": {},
            "clientInfo": {"name": "tenon-shield", "version": env!("CARGO_PKG_VERSION")}}});
        let (_, session) = self.call(None, &hello).await?;
        let session = session.as_deref();
        let ready = json!({"jsonrpc": "2.0", "method": "notifications/initialized"});
        self.call(session, &ready).await?;

        let mut tools = Vec::new();
        let mut params = json!({});
        for page in 1..=100 {
            let list =
                json!({"jsonrpc": "2.0", "id": id(page), "method": "tools/list", "params": params});
            let (reply, _) = self.call(session, &list).await?;
            let found = reply["result"]["tools"]
                .as_array()
                .ok_or_else(|| format!("tools/list failed: {}", reply["error"]["message"]))?;
            tools.extend(found.iter().cloned());
            match reply["result"].get("nextCursor") {
                Some(next) if !next.is_null() => params = json!({"cursor": next}),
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
