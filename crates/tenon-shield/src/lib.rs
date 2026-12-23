//! The server-side gateway: nothing reaches the upstream MCP server without a
//! completed handshake and a valid per-request signature.

pub mod config;
pub mod server;
pub mod sql;
pub mod upstream;

pub use config::ShieldConfig;
pub use server::{Shield, ShieldError};
