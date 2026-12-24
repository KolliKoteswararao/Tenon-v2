//! The client-side gateway. Every decision here is deterministic.

pub mod bridge;
pub mod classify;
pub mod config;
pub mod engine;
pub mod keys;
pub mod launch;
pub mod mcp;
pub mod paths;
pub mod policy;
pub mod recourse;
pub mod rpc;
pub mod serve;
pub mod sse;
pub mod transport;

pub use engine::{Engine, Options};
pub use policy::Mode;
