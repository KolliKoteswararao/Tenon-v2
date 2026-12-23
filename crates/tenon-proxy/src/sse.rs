//! Incremental `text/event-stream` parsing.

/// Feed bytes, take complete events' `data` payloads.
#[derive(Default)]
pub struct SseParser {
    buffer: Vec<u8>,
    data: Vec<String>,
    held: usize,
}

/// One event may not grow past this.
const MAX_EVENT_BYTES: usize = 8 * 1024 * 1024;

impl SseParser {
    /// `Err` means the peer sent an oversized event and the stream must close.
    pub fn push(&mut self, bytes: &[u8]) -> Result<Vec<String>, &'static str> {
        self.buffer.extend_from_slice(bytes);
        let mut events = Vec::new();
        while let Some(end) = self.buffer.iter().position(|&b| b == b'\n') {
            let line: Vec<u8> = self.buffer.drain(..=end).collect();
            let line = String::from_utf8_lossy(&line);
            let line = line.trim_end_matches(['\r', '\n']);
            if line.is_empty() {
                if !self.data.is_empty() {
                    events.push(std::mem::take(&mut self.data).join("\n"));
                    self.held = 0;
                }
            } else if let Some(data) = line.strip_prefix("data:") {
                self.held += data.len();
                self.data
                    .push(data.strip_prefix(' ').unwrap_or(data).to_string());
            }
            if self.held > MAX_EVENT_BYTES {
                return Err("event too large");
            }
        }
        if self.buffer.len() > MAX_EVENT_BYTES {
            return Err("event too large");
        }
        Ok(events)
    }
}

pub fn event(data: &str) -> String {
    format!("data: {data}\n\n")
}
