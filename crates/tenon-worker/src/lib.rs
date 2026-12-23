//! The local Tenon API. Everything here is deterministic; the only outbound
//! network traffic is to GitHub.

mod analyze;
mod api;
mod attest;
mod cache;
mod directory;
mod fixtures;
pub mod github;
mod ingest;
mod limit;
pub mod repo;
mod scan;
mod simulate;

pub use api::{AppState, DEFAULT_ORIGINS, Settings, app, check_exposure};
pub use limit::{Limits, TrustProxy};
