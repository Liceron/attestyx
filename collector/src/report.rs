//! Local reports over the store: sessions seen on disk and whether their
//! model traffic went through the proxy (bypass detection).
//!
//! Join keys (verified live):
//! * Claude Code: every assistant line in the session file carries the
//!   upstream `requestId`, equal to the `request-id` response header the
//!   proxy recorded -> per-request coverage.
//! * Codex: the `session-id` request header equals the rollout file's uuid
//!   -> per-session coverage.
//! * Antigravity: labels.cascade_id in each request equals the conversation
//!   file name (conversations/<id>.db) -> per-session coverage.
//! * Gemini / OpenCode / Grok: session-level match on the summary's
//!   session_id, not verified live -> shown as "unmatched" rather than
//!   "BYPASSED" when no match is found.

use anyhow::Result;
use rusqlite::Connection;

#[derive(Debug)]
pub struct SessionRow {
    pub agent: String,
    pub session_id: String,
    pub first: Option<String>,
    pub last: Option<String>,
    pub prompts: i64,
    pub tool_calls: i64,
    pub cwd: Option<String>,
    pub model: Option<String>,
    /// Requests the agent made (Claude: distinct request ids).
    pub requests: i64,
    /// Of those, how many the proxy saw.
    pub proxied: i64,
    pub session_seen_by_proxy: bool,
}

impl SessionRow {
    pub fn coverage(&self) -> &'static str {
        // Only Claude Code and Codex have a verified join key between their
        // session files and proxy traffic. For other agents a session the
        // proxy did not match is "unmatched", not proof of a bypass.
        // ("history" = Antigravity prompts logged without a conversation id.)
        // IDE chats read from disk only (traffic goes to the vendor's own
        // servers): there is no proxy record to compare against.
        if matches!(self.agent.as_str(), "cursor" | "vscode") {
            return "reader-only";
        }
        let verified_join =
            matches!(self.agent.as_str(), "claude" | "codex" | "antigravity" | "antigravity-ide") && self.session_id != "history";
        if !verified_join {
            return if self.session_seen_by_proxy { "proxied" } else { "unmatched" };
        }
        if self.agent == "claude" && self.requests > 0 {
            if self.proxied == self.requests {
                "proxied"
            } else if self.proxied == 0 {
                "BYPASSED"
            } else {
                "PARTIAL"
            }
        } else if self.session_seen_by_proxy {
            "proxied"
        } else if self.prompts > 0 {
            "BYPASSED"
        } else {
            "-"
        }
    }
}

pub fn sessions(conn: &Connection, limit: usize) -> Result<Vec<SessionRow>> {
    let mut stmt = conn.prepare(
        "WITH s AS (
            SELECT agent, session_id,
                   MIN(ts) AS first, MAX(ts) AS last,
                   SUM(kind = 'user_prompt') AS prompts,
                   SUM(kind = 'tool_call') AS tool_calls,
                   MAX(cwd) AS cwd, MAX(model) AS model
            FROM session_events
            GROUP BY agent, session_id
         ),
         req AS (
            SELECT e.agent, e.session_id,
                   COUNT(DISTINCT e.request_id) AS requests,
                   COUNT(DISTINCT x.upstream_request_id) AS proxied
            FROM session_events e
            LEFT JOIN exchanges x ON x.upstream_request_id = e.request_id
            WHERE e.agent = 'claude' AND e.request_id LIKE 'req_%'
            GROUP BY e.agent, e.session_id
         ),
         seen AS (
            SELECT DISTINCT json_extract(summary, '$.session_id') AS sid
            FROM exchanges WHERE summary IS NOT NULL
         )
         SELECT s.agent, s.session_id, s.first, s.last, s.prompts, s.tool_calls, s.cwd, s.model,
                COALESCE(req.requests, 0), COALESCE(req.proxied, 0),
                EXISTS (SELECT 1 FROM seen WHERE seen.sid = s.session_id)
         FROM s LEFT JOIN req ON req.agent = s.agent AND req.session_id = s.session_id
         ORDER BY s.last DESC
         LIMIT ?1",
    )?;
    let rows = stmt
        .query_map([limit as i64], |r| {
            Ok(SessionRow {
                agent: r.get(0)?,
                session_id: r.get(1)?,
                first: r.get(2)?,
                last: r.get(3)?,
                prompts: r.get::<_, Option<i64>>(4)?.unwrap_or(0),
                tool_calls: r.get::<_, Option<i64>>(5)?.unwrap_or(0),
                cwd: r.get(6)?,
                model: r.get(7)?,
                requests: r.get(8)?,
                proxied: r.get(9)?,
                session_seen_by_proxy: r.get(10)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

pub fn print_sessions(rows: &[SessionRow], only_bypass: bool) {
    let mut shown = 0;
    for r in rows {
        let cov = r.coverage();
        if only_bypass && !(cov == "BYPASSED" || cov == "PARTIAL") {
            continue;
        }
        shown += 1;
        let reqs = if r.agent == "claude" { format!(" {}/{} requests via proxy", r.proxied, r.requests) } else { String::new() };
        println!(
            "{:<8} {}  {:<9} prompts={} tool_calls={}{}",
            r.agent, r.session_id, cov, r.prompts, r.tool_calls, reqs
        );
        println!(
            "         {} → {}  cwd={}  model={}",
            r.first.as_deref().unwrap_or("?"),
            r.last.as_deref().unwrap_or("?"),
            r.cwd.as_deref().unwrap_or("?"),
            r.model.as_deref().unwrap_or("?")
        );
    }
    if only_bypass && shown == 0 {
        println!("no bypassed sessions found");
    }
}
