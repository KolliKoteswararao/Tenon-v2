//! Per-session limits on how much can change.

use std::collections::BTreeSet;

use crate::config::BlastRadiusSection;

/// What one call would add to the counters.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Footprint {
    /// Files it names and changes.
    pub files: BTreeSet<String>,
    pub delete: bool,
    pub write: bool,
    /// It leaves this machine or cannot be seen from here.
    pub external: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("blast-radius limit {limit} ({max}) reached")]
pub struct Exceeded {
    pub limit: &'static str,
    pub max: u64,
}

#[derive(Debug, Clone)]
pub struct BlastRadiusTracker {
    limits: BlastRadiusSection,
    files: BTreeSet<String>,
    deletes: u64,
    writes: u64,
    external: u64,
}

impl BlastRadiusTracker {
    pub fn new(limits: BlastRadiusSection) -> Self {
        Self {
            limits,
            files: BTreeSet::new(),
            deletes: 0,
            writes: 0,
            external: 0,
        }
    }

    /// Whether the call still fits. Changes nothing.
    pub fn check(&self, call: &Footprint) -> Result<(), Exceeded> {
        if !self.limits.enabled {
            return Ok(());
        }
        let new_files = call.files.difference(&self.files).count() as u64;
        let over = [
            (
                "max_files_modified",
                new_files > 0,
                self.files.len() as u64 + new_files,
                self.limits.max_files_modified,
            ),
            (
                "max_deletes",
                call.delete,
                self.deletes + 1,
                self.limits.max_deletes,
            ),
            (
                "max_writes",
                call.write,
                self.writes + 1,
                self.limits.max_writes,
            ),
            (
                "max_external_calls",
                call.external,
                self.external + 1,
                self.limits.max_external_calls,
            ),
        ]
        .into_iter()
        .find(|(_, counts, total, max)| *counts && total > max);
        match over {
            Some((limit, _, _, max)) => Err(Exceeded { limit, max }),
            None => Ok(()),
        }
    }

    /// Counts a call that is being sent to the server.
    pub fn record(&mut self, call: &Footprint) {
        self.files.extend(call.files.iter().cloned());
        self.deletes += u64::from(call.delete);
        self.writes += u64::from(call.write);
        self.external += u64::from(call.external);
    }
}
