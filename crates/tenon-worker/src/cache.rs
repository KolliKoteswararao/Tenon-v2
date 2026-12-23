//! Completed scans of default branches, kept in SQLite so the directory, the
//! dossier and the badge survive a restart without any hosted database.

use std::path::Path;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use rusqlite::{Connection, OptionalExtension, params};
use serde_json::Value;

use crate::directory::row;
use crate::scan::Payload;

/// Oldest scans beyond this are dropped.
const MAX_SCANS: i64 = 1000;
const MAX_LISTED: i64 = 500;

pub(crate) struct Cache(Mutex<Connection>);

fn key(owner: &str, repo: &str) -> String {
    format!("{owner}/{repo}").to_ascii_lowercase()
}

impl Cache {
    pub fn open(path: &Path) -> Result<Self, String> {
        let failed = |e: &dyn std::fmt::Display| format!("scan cache {}: {e}", path.display());
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent).map_err(|e| failed(&e))?;
        }
        let db = Connection::open(path).map_err(|e| failed(&e))?;
        db.busy_timeout(Duration::from_millis(5000))
            .and_then(|()| {
                db.execute_batch(
                    "PRAGMA journal_mode = WAL;
                     CREATE TABLE IF NOT EXISTS scans (
                         key            TEXT PRIMARY KEY,
                         public         INTEGER NOT NULL,
                         scanned_at_ms  INTEGER NOT NULL,
                         summary        TEXT NOT NULL,
                         payload        TEXT NOT NULL
                     );",
                )
            })
            .map_err(|e| failed(&e))?;
        Ok(Self(Mutex::new(db)))
    }

    fn db(&self) -> MutexGuard<'_, Connection> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The stored JSON, exactly as it was first served. A repository not
    /// confirmed public is returned only to the operator.
    pub fn get(&self, owner: &str, repo: &str, operator: bool) -> rusqlite::Result<Option<String>> {
        self.db()
            .query_row(
                "SELECT payload FROM scans WHERE key = ?1 AND (public = 1 OR ?2)",
                params![key(owner, repo), operator],
                |r| r.get(0),
            )
            .optional()
    }

    pub fn put(&self, payload: &Payload, public: bool) -> Result<(), String> {
        let text = serde_json::to_string(payload).map_err(|e| e.to_string())?;
        let at = i64::try_from(payload.scanned_at_ms).unwrap_or(i64::MAX);
        let db = self.db();
        db.execute(
            "INSERT OR REPLACE INTO scans (key, public, scanned_at_ms, summary, payload)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                key(&payload.owner, &payload.repo),
                public,
                at,
                row(payload).to_string(),
                text
            ],
        )
        .and_then(|_| {
            db.execute(
                "DELETE FROM scans WHERE key NOT IN
                     (SELECT key FROM scans ORDER BY scanned_at_ms DESC LIMIT ?1)",
                [MAX_SCANS],
            )
        })
        .map(|_| ())
        .map_err(|e| e.to_string())
    }

    /// Directory rows of public repositories, newest first.
    pub fn public_rows(&self) -> rusqlite::Result<Vec<Value>> {
        let db = self.db();
        let mut statement = db.prepare(
            "SELECT summary FROM scans WHERE public = 1 ORDER BY scanned_at_ms DESC LIMIT ?1",
        )?;
        let rows = statement.query_map([MAX_LISTED], |r| r.get::<_, String>(0))?;
        // A row written by another version is left out rather than guessed at.
        Ok(rows
            .collect::<rusqlite::Result<Vec<_>>>()?
            .iter()
            .filter_map(|text| serde_json::from_str(text).ok())
            .collect())
    }
}
