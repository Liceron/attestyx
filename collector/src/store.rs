//! Local SQLite store. Everything captured on the laptop lands here first
//! (so nothing is lost while offline); a later shipper sends unsynced rows
//! to the server.
//!
//! Writes from the proxy go through a channel to one writer thread, so a
//! slow or broken database can never stall or fail an agent request.

use std::path::Path;
use std::sync::mpsc;

use anyhow::{Context, Result};
use rusqlite::{params, Connection};

use crate::codec;
use crate::extract;
use crate::policy;

const SCHEMA: &str = r#"
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;

CREATE TABLE IF NOT EXISTS exchanges (
    id                  TEXT PRIMARY KEY,
    started_at          TEXT NOT NULL,
    ended_at            TEXT,
    duration_ms         INTEGER,
    provider            TEXT NOT NULL,
    method              TEXT NOT NULL,
    path                TEXT NOT NULL,
    status              INTEGER,
    complete            INTEGER NOT NULL,      -- 1 = stream finished normally
    error               TEXT,
    upstream_request_id TEXT,
    req_headers         TEXT,                  -- JSON, credentials redacted
    resp_headers        TEXT,
    req_encoding        TEXT,
    resp_encoding       TEXT,
    req_bytes           INTEGER,               -- size on the wire
    resp_bytes          INTEGER,
    req_body            BLOB,                  -- zstd(decoded body)
    resp_body           BLOB,
    summary             TEXT,                  -- JSON extracted by extract.rs
    os_user             TEXT,
    host                TEXT,
    synced              INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS exchanges_started ON exchanges(started_at);
CREATE INDEX IF NOT EXISTS exchanges_synced ON exchanges(synced);
CREATE INDEX IF NOT EXISTS exchanges_upstream_req ON exchanges(upstream_request_id);

CREATE TABLE IF NOT EXISTS session_events (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    agent        TEXT NOT NULL,          -- claude | codex | gemini | opencode
    session_id   TEXT NOT NULL,
    source_file  TEXT NOT NULL,
    pos          INTEGER NOT NULL,      -- byte offset of the line (JSONL), message index (JSON), rowid (SQLite)
    ts           TEXT,
    kind         TEXT NOT NULL,          -- user_prompt | assistant_text | tool_call | tool_result | meta | other
    role         TEXT,
    text         TEXT,
    tool_name    TEXT,
    tool_input   TEXT,
    cwd          TEXT,
    git_branch   TEXT,
    model        TEXT,
    request_id   TEXT,
    raw          TEXT NOT NULL,          -- the original line, stored as-is
    os_user      TEXT,
    host         TEXT,
    synced       INTEGER NOT NULL DEFAULT 0,
    UNIQUE(source_file, pos)
);
CREATE INDEX IF NOT EXISTS session_events_session ON session_events(agent, session_id);
CREATE INDEX IF NOT EXISTS session_events_request ON session_events(request_id);

-- Policy findings (skills / plugins / MCP servers) from the proxy.
CREATE TABLE IF NOT EXISTS violations (
    id             TEXT PRIMARY KEY,
    at             TEXT NOT NULL,
    exchange_id    TEXT,
    agent          TEXT,
    session_id     TEXT,
    kind           TEXT NOT NULL,          -- skill | plugin | mcp_server
    name           TEXT NOT NULL,
    state          TEXT NOT NULL,          -- denied | unreviewed
    action         TEXT NOT NULL,          -- reported | blocked
    policy_version INTEGER,
    synced         INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS file_offsets (
    path        TEXT PRIMARY KEY,
    offset      INTEGER NOT NULL,
    line_no     INTEGER NOT NULL,
    size        INTEGER NOT NULL,
    updated_at  TEXT NOT NULL
);
"#;

pub fn open(path: &Path) -> Result<Connection> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
        restrict(dir, 0o700);
    }
    let conn = Connection::open(path).with_context(|| format!("open {}", path.display()))?;
    restrict(path, 0o600);
    conn.busy_timeout(std::time::Duration::from_secs(5))?;
    conn.execute_batch(SCHEMA)?;
    migrate(&conn)?;
    Ok(conn)
}

/// Additive migrations for databases created by older versions.
fn migrate(conn: &Connection) -> Result<()> {
    let has = |table: &str, col: &str| -> Result<bool> {
        let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
        let cols: Vec<String> = stmt.query_map([], |r| r.get(1))?.collect::<rusqlite::Result<_>>()?;
        Ok(cols.iter().any(|c| c == col))
    };
    // rev: bumped whenever a row's content changes, so the shipper only marks
    // a row synced if it is unchanged since it was read.
    if !has("session_events", "rev")? {
        conn.execute_batch("ALTER TABLE session_events ADD COLUMN rev INTEGER NOT NULL DEFAULT 0")?;
    }
    if !has("exchanges", "rev")? {
        conn.execute_batch("ALTER TABLE exchanges ADD COLUMN rev INTEGER NOT NULL DEFAULT 0")?;
    }
    Ok(())
}

#[cfg(unix)]
fn restrict(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));
}
#[cfg(not(unix))]
fn restrict(_path: &Path, _mode: u32) {}

/// One request/response pair captured by the proxy. Bodies are the raw
/// wire bytes; decoding and extraction happen on the writer thread, off the
/// request path.
#[derive(Debug)]
pub struct ExchangeRecord {
    pub id: String,
    pub started_at: String,
    pub ended_at: String,
    pub duration_ms: i64,
    pub provider: &'static str,
    pub method: String,
    pub path: String,
    pub status: Option<u16>,
    pub complete: bool,
    pub error: Option<String>,
    pub upstream_request_id: Option<String>,
    pub req_headers: serde_json::Value,
    pub resp_headers: serde_json::Value,
    pub req_encoding: Option<String>,
    pub resp_encoding: Option<String>,
    pub req_body: bytes::Bytes,
    pub resp_body: Vec<u8>,
    pub os_user: String,
    pub host: String,
    /// Set when the proxy refused the request under block-mode policy.
    pub policy_block: Option<PolicyBlock>,
}

/// What the proxy blocked, and under which policy version.
#[derive(Debug, Clone)]
pub struct PolicyBlock {
    pub findings: Vec<policy::Finding>,
    pub version: i64,
}

enum Msg {
    Record(Box<ExchangeRecord>),
    /// Barrier: acknowledged once every earlier record has been written.
    Flush(mpsc::Sender<()>),
}

/// Handle used by the proxy to hand records to the writer thread.
#[derive(Clone)]
pub struct Recorder {
    tx: mpsc::Sender<Msg>,
}

impl Recorder {
    /// Fire-and-forget. If the writer is gone the record is dropped and the
    /// request is unaffected (fail open).
    pub fn record(&self, rec: ExchangeRecord) {
        if self.tx.send(Msg::Record(Box::new(rec))).is_err() {
            tracing::warn!("recorder unavailable; exchange not stored");
        }
    }

    /// Wait until everything recorded so far is on disk (used before exit,
    /// so the last exchange is never lost and mistaken for a bypass).
    pub fn flush(&self, timeout: std::time::Duration) -> bool {
        let (ack_tx, ack_rx) = mpsc::channel();
        if self.tx.send(Msg::Flush(ack_tx)).is_err() {
            return false;
        }
        ack_rx.recv_timeout(timeout).is_ok()
    }
}

pub fn spawn_writer(db: &Path) -> Result<Recorder> {
    let conn = open(db)?;
    let (tx, rx) = mpsc::channel::<Msg>();
    std::thread::Builder::new()
        .name("attestyx-writer".into())
        .spawn(move || {
            for msg in rx {
                match msg {
                    Msg::Record(rec) => {
                        if let Err(e) = write_exchange(&conn, *rec) {
                            tracing::error!("failed to store exchange: {e:#}");
                        }
                    }
                    Msg::Flush(ack) => {
                        let _ = ack.send(());
                    }
                }
            }
        })?;
    Ok(Recorder { tx })
}

/// Agent session id from request headers. This is the join key with the
/// agent's own session files (bypass detection).
fn session_id_from_headers(h: &serde_json::Value) -> Option<String> {
    ["x-claude-code-session-id", "session-id"]
        .iter()
        .find_map(|k| h.get(*k).and_then(|v| v.as_str()).map(str::to_string))
}

/// Extract the summary and add the header session id. Returns the summary
/// and whether the stream reached its final event.
fn build_summary(
    provider: &str,
    path: &str,
    req_headers: &serde_json::Value,
    req: &[u8],
    resp: &[u8],
) -> (Option<serde_json::Value>, bool) {
    let mut summary = extract::summarize(provider, path, req, resp);
    let mut finished = false;
    if let Some(serde_json::Value::Object(map)) = summary.as_mut() {
        if let Some(sid) = session_id_from_headers(req_headers) {
            map.entry("session_id").or_insert_with(|| serde_json::json!(sid));
        }
        if let Some(agent) = req_headers.get("user-agent").and_then(|v| v.as_str()).and_then(extract::agent_from_user_agent) {
            map.insert("agent".into(), serde_json::json!(agent));
        }
        finished = map.get("stream_complete").and_then(|v| v.as_bool()) == Some(true);
    }
    (summary, finished)
}

/// Re-run extraction over every stored exchange (after the extractor
/// improves). Returns the number of rows updated.
pub fn reindex(conn: &Connection) -> Result<usize> {
    let mut stmt = conn.prepare("SELECT id, provider, path, req_headers, req_body, resp_body, complete FROM exchanges")?;
    let rows: Vec<(String, String, String, Option<String>, Option<Vec<u8>>, Option<Vec<u8>>, i64)> = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?)))?
        .collect::<rusqlite::Result<_>>()?;
    let mut n = 0;
    for (id, provider, path, headers, req, resp, complete) in rows {
        let headers: serde_json::Value = headers.and_then(|h| serde_json::from_str(&h).ok()).unwrap_or_default();
        let req = codec::unpack(&req.unwrap_or_default());
        let resp = codec::unpack(&resp.unwrap_or_default());
        let (summary, finished) = build_summary(&provider, &path, &headers, &req, &resp);
        if finished && complete == 0 {
            conn.execute("UPDATE exchanges SET complete = 1, error = NULL WHERE id = ?1", [&id])?;
        }
        conn.execute(
            "UPDATE exchanges SET summary = ?1, synced = 0, rev = rev + 1 WHERE id = ?2",
            params![summary.map(|v| v.to_string()), id],
        )?;
        n += 1;
    }
    Ok(n)
}

fn write_exchange(conn: &Connection, mut rec: ExchangeRecord) -> Result<()> {
    let req_decoded = codec::decode(rec.req_encoding.as_deref(), &rec.req_body);
    let resp_decoded = codec::decode(rec.resp_encoding.as_deref(), &rec.resp_body);

    let (summary, finished) = build_summary(rec.provider, &rec.path, &rec.req_headers, &req_decoded, &resp_decoded);
    // Some agents (Codex) hang up as soon as the final event arrives, before
    // the server closes the stream. That exchange is complete.
    if finished && !rec.complete {
        rec.complete = true;
        rec.error = None;
    }
    if let Err(e) = write_violations(conn, &rec, summary.as_ref()) {
        tracing::error!("failed to store policy findings: {e:#}");
    }
    let summary = summary.map(|v| v.to_string());

    conn.execute(
        "INSERT OR REPLACE INTO exchanges (
            id, started_at, ended_at, duration_ms, provider, method, path, status,
            complete, error, upstream_request_id, req_headers, resp_headers,
            req_encoding, resp_encoding, req_bytes, resp_bytes, req_body, resp_body,
            summary, os_user, host
        ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22)",
        params![
            rec.id,
            rec.started_at,
            rec.ended_at,
            rec.duration_ms,
            rec.provider,
            rec.method,
            rec.path,
            rec.status,
            rec.complete as i64,
            rec.error,
            rec.upstream_request_id,
            rec.req_headers.to_string(),
            rec.resp_headers.to_string(),
            rec.req_encoding,
            rec.resp_encoding,
            rec.req_body.len() as i64,
            rec.resp_body.len() as i64,
            codec::pack(&req_decoded)?,
            codec::pack(&resp_decoded)?,
            summary,
            rec.os_user,
            rec.host,
        ],
    )?;
    Ok(())
}

/// Policy findings for one exchange: `blocked` if the proxy refused it,
/// otherwise `reported` for anything the current policy flags. Ids are
/// deterministic per session, so a skill loaded on every turn is stored once.
fn write_violations(conn: &Connection, rec: &ExchangeRecord, summary: Option<&serde_json::Value>) -> Result<()> {
    let Some(s) = summary else { return Ok(()) };
    let Some(agent) = s.get("agent").and_then(|v| v.as_str()) else { return Ok(()) };
    let session = s.get("session_id").and_then(|v| v.as_str()).unwrap_or(&rec.id);
    let (findings, action, version) = match &rec.policy_block {
        Some(b) => (b.findings.clone(), "blocked", b.version),
        None => {
            let (Some(p), Some(loaded)) = (policy::current(), s.get("loaded")) else { return Ok(()) };
            (policy::evaluate(&p, agent, loaded), "reported", p.version)
        }
    };
    for f in &findings {
        conn.execute(
            "INSERT OR IGNORE INTO violations (id, at, exchange_id, agent, session_id, kind, name, state, action, policy_version)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
            params![
                policy::violation_id(session, agent, f, action, version),
                rec.started_at,
                rec.id,
                agent,
                session,
                f.kind,
                f.name,
                f.state,
                action,
                version
            ],
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(id: &str, block: Option<PolicyBlock>) -> ExchangeRecord {
        let req = serde_json::json!({
            "model": "m", "stream": true,
            "system": [{"type": "text", "text": "The following skills are available for use with the Skill tool:\n\n- pdf: p\n"}],
            "messages": [{"role": "user", "content": "hi"}]
        });
        ExchangeRecord {
            id: id.into(),
            started_at: "2026-11-21T00:00:00Z".into(),
            ended_at: "2026-11-21T00:00:01Z".into(),
            duration_ms: 1,
            provider: "anthropic",
            method: "POST".into(),
            path: "/v1/messages?beta=true".into(),
            status: Some(403),
            complete: true,
            error: None,
            upstream_request_id: None,
            req_headers: serde_json::json!({"user-agent": "claude-cli/2.0 (external, cli)", "x-claude-code-session-id": "S1"}),
            resp_headers: serde_json::Value::Null,
            req_encoding: None,
            resp_encoding: None,
            req_body: bytes::Bytes::from(req.to_string()),
            resp_body: Vec::new(),
            os_user: "u".into(),
            host: "h".into(),
            policy_block: block,
        }
    }

    #[test]
    fn blocked_requests_store_one_violation_per_session() {
        let dir = std::env::temp_dir().join(format!("attestyx-store-test-{}", std::process::id()));
        let conn = open(&dir.join("t.db")).unwrap();
        let block = || {
            Some(PolicyBlock {
                findings: vec![policy::Finding { kind: "skill", name: "pdf".into(), state: "denied".into() }],
                version: 7,
            })
        };
        write_exchange(&conn, rec("x1", block())).unwrap();
        write_exchange(&conn, rec("x2", block())).unwrap(); // same session: no duplicate
        let rows: Vec<(String, String, String, String, i64)> = conn
            .prepare("SELECT agent, session_id, name, action, policy_version FROM violations")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(rows, vec![("claude".into(), "S1".into(), "pdf".into(), "blocked".into(), 7)]);
        // Both exchanges themselves are kept (the dashboard shows each refusal).
        let n: i64 = conn.query_row("SELECT count(*) FROM exchanges WHERE status = 403", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 2);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
