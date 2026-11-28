//! Shipping local records to the Attestyx server.
//!
//! * `attestyx enroll --server URL --token TOKEN` registers this laptop once
//!   and stores the device key in `<data dir>/config.json` (mode 0600).
//! * `attestyx sync` sends everything not yet sent.
//! * `attestyx daemon` ships in the background: policy violations every
//!   few seconds, everything else in batches.
//!
//! A row is marked synced only after the server answered 2xx, and only if it
//! did not change while it was in flight (`rev`). The server's ingest is
//! idempotent, so a retry after a lost response is harmless.

use std::path::Path;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use base64::Engine;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::config;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    pub server_url: String,
    pub device_id: i64,
    pub api_key: String,
}

pub fn config_path() -> std::path::PathBuf {
    config::data_dir().join("config.json")
}

pub fn load_config() -> Option<ServerConfig> {
    serde_json::from_slice(&std::fs::read(config_path()).ok()?).ok()
}

fn save_config(c: &ServerConfig) -> Result<()> {
    let path = config_path();
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(&path, serde_json::to_vec_pretty(c)?)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

fn client() -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(120))
        .build()?)
}

pub async fn enroll(server: &str, token: &str) -> Result<ServerConfig> {
    let id = config::Identity::detect();
    let url = format!("{}/v1/enroll", server.trim_end_matches('/'));
    let resp = client()?
        .post(&url)
        .json(&json!({ "token": token, "name": id.host, "os_user": id.os_user }))
        .send()
        .await
        .with_context(|| format!("cannot reach {url}"))?;
    let status = resp.status();
    let body: Value = serde_json::from_slice(&resp.bytes().await?).unwrap_or(Value::Null);
    if !status.is_success() {
        bail!("enrollment refused ({status}): {}", body.get("detail").and_then(Value::as_str).unwrap_or(""));
    }
    let cfg = ServerConfig {
        server_url: server.trim_end_matches('/').to_string(),
        device_id: body["device_id"].as_i64().context("server returned no device_id")?,
        api_key: body["api_key"].as_str().context("server returned no api_key")?.to_string(),
    };
    save_config(&cfg)?;
    Ok(cfg)
}

/// Rows picked for one batch, with the revision each had when read.
#[derive(Default)]
struct Batch {
    body: Value,
    exchanges: Vec<(String, i64)>,
    events: Vec<(i64, i64)>,
    violations: Vec<String>,
}

impl Batch {
    fn is_empty(&self) -> bool {
        self.exchanges.is_empty() && self.events.is_empty() && self.violations.is_empty()
    }
}

const EXCHANGES_PER_BATCH: usize = 20; // bodies can be ~1 MB each
const EVENTS_PER_BATCH: usize = 2000;

fn b64(v: Option<Vec<u8>>) -> Value {
    match v {
        Some(b) if !b.is_empty() => json!(base64::engine::general_purpose::STANDARD.encode(b)),
        _ => Value::Null,
    }
}

fn read_batch(conn: &Connection, violations_only: bool) -> Result<Batch> {
    let mut b = Batch::default();
    let mut violations = Vec::new();
    {
        let mut stmt = conn.prepare(
            "SELECT id, at, exchange_id, agent, session_id, kind, name, state, action, policy_version
             FROM violations WHERE synced = 0 LIMIT 1000",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(json!({
                "id": r.get::<_, String>(0)?, "at": r.get::<_, String>(1)?,
                "exchange_id": r.get::<_, Option<String>>(2)?, "agent": r.get::<_, Option<String>>(3)?,
                "session_id": r.get::<_, Option<String>>(4)?, "kind": r.get::<_, String>(5)?,
                "name": r.get::<_, String>(6)?, "state": r.get::<_, String>(7)?,
                "action": r.get::<_, String>(8)?, "policy_version": r.get::<_, Option<i64>>(9)?,
            }))
        })?;
        for v in rows {
            let v = v?;
            b.violations.push(v["id"].as_str().unwrap_or_default().to_string());
            violations.push(v);
        }
    }
    let mut exchanges = Vec::new();
    let mut events = Vec::new();
    if !violations_only {
        let mut stmt = conn.prepare(
            "SELECT id, started_at, duration_ms, provider, method, path, status, complete, error,
                    upstream_request_id, summary, os_user, host, req_body, resp_body, rev
             FROM exchanges WHERE synced = 0 ORDER BY started_at LIMIT ?1",
        )?;
        let rows = stmt.query_map([EXCHANGES_PER_BATCH as i64], |r| {
            let summary: Option<String> = r.get(10)?;
            Ok((
                json!({
                    "id": r.get::<_, String>(0)?, "started_at": r.get::<_, String>(1)?,
                    "duration_ms": r.get::<_, Option<i64>>(2)?, "provider": r.get::<_, String>(3)?,
                    "method": r.get::<_, String>(4)?, "path": r.get::<_, String>(5)?,
                    "status": r.get::<_, Option<i64>>(6)?, "complete": r.get::<_, i64>(7)? == 1,
                    "error": r.get::<_, Option<String>>(8)?, "upstream_request_id": r.get::<_, Option<String>>(9)?,
                    "summary": summary.and_then(|s| serde_json::from_str::<Value>(&s).ok()),
                    "os_user": r.get::<_, Option<String>>(11)?, "host": r.get::<_, Option<String>>(12)?,
                    "req_body_zstd_b64": b64(r.get(13)?), "resp_body_zstd_b64": b64(r.get(14)?),
                }),
                r.get::<_, i64>(15)?,
            ))
        })?;
        for row in rows {
            let (v, rev) = row?;
            b.exchanges.push((v["id"].as_str().unwrap_or_default().to_string(), rev));
            exchanges.push(v);
        }
        let mut stmt = conn.prepare(
            "SELECT id, source_file, pos, agent, session_id, ts, kind, role, text, tool_name, tool_input,
                    cwd, git_branch, model, request_id, os_user, host, rev
             FROM session_events WHERE synced = 0 AND kind NOT IN ('seen') ORDER BY id LIMIT ?1",
        )?;
        let rows = stmt.query_map([EVENTS_PER_BATCH as i64], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(17)?,
                json!({
                    "source_file": r.get::<_, String>(1)?, "pos": r.get::<_, i64>(2)?,
                    "agent": r.get::<_, String>(3)?, "session_id": r.get::<_, String>(4)?,
                    "ts": r.get::<_, Option<String>>(5)?, "kind": r.get::<_, String>(6)?,
                    "role": r.get::<_, Option<String>>(7)?, "text": r.get::<_, Option<String>>(8)?,
                    "tool_name": r.get::<_, Option<String>>(9)?, "tool_input": r.get::<_, Option<String>>(10)?,
                    "cwd": r.get::<_, Option<String>>(11)?, "git_branch": r.get::<_, Option<String>>(12)?,
                    "model": r.get::<_, Option<String>>(13)?, "request_id": r.get::<_, Option<String>>(14)?,
                    "os_user": r.get::<_, Option<String>>(15)?, "host": r.get::<_, Option<String>>(16)?,
                }),
            ))
        })?;
        for row in rows {
            let (id, rev, v) = row?;
            b.events.push((id, rev));
            events.push(v);
        }
    }
    b.body = json!({ "exchanges": exchanges, "session_events": events, "violations": violations });
    Ok(b)
}

fn mark_synced(conn: &mut Connection, b: &Batch) -> Result<()> {
    let tx = conn.transaction()?;
    for (id, rev) in &b.exchanges {
        tx.execute("UPDATE exchanges SET synced = 1 WHERE id = ?1 AND rev = ?2", params![id, rev])?;
    }
    for (id, rev) in &b.events {
        tx.execute("UPDATE session_events SET synced = 1 WHERE id = ?1 AND rev = ?2", params![id, rev])?;
    }
    for id in &b.violations {
        tx.execute("UPDATE violations SET synced = 1 WHERE id = ?1", params![id])?;
    }
    tx.commit()?;
    Ok(())
}

#[derive(Debug, Default, Clone, Copy)]
pub struct SyncStats {
    pub exchanges: usize,
    pub session_events: usize,
    pub violations: usize,
}

/// Send batches until nothing is left (or `violations_only`). Stops at the
/// first error; unsent rows stay unsynced and are retried next time.
pub async fn sync_once(db: &Path, cfg: &ServerConfig, violations_only: bool) -> Result<SyncStats> {
    let http = client()?;
    let url = format!("{}/v1/ingest", cfg.server_url);
    let mut total = SyncStats::default();
    loop {
        let db_path = db.to_path_buf();
        let batch = tokio::task::spawn_blocking(move || -> Result<Batch> {
            read_batch(&crate::store::open(&db_path)?, violations_only)
        })
        .await??;
        if batch.is_empty() {
            return Ok(total);
        }
        let resp = http
            .post(&url)
            .bearer_auth(&cfg.api_key)
            .json(&batch.body)
            .send()
            .await
            .with_context(|| format!("cannot reach {url}"))?;
        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            bail!("server refused batch ({status}): {}", text.chars().take(300).collect::<String>());
        }
        total.exchanges += batch.exchanges.len();
        total.session_events += batch.events.len();
        total.violations += batch.violations.len();
        let db_path = db.to_path_buf();
        let done_all = violations_only
            || (batch.exchanges.len() < EXCHANGES_PER_BATCH && batch.events.len() < EVENTS_PER_BATCH);
        tokio::task::spawn_blocking(move || -> Result<()> { mark_synced(&mut crate::store::open(&db_path)?, &batch) }).await??;
        if done_all {
            return Ok(total);
        }
    }
}

/// Background shipper for the daemon: violations every 5 s, everything
/// every 30 s. Errors are logged; the next round retries.
pub async fn run_shipper(db: std::path::PathBuf) {
    let mut tick: u64 = 0;
    loop {
        if let Some(cfg) = load_config() {
            let full = tick % 6 == 0;
            match sync_once(&db, &cfg, !full).await {
                Ok(s) if s.exchanges + s.session_events + s.violations > 0 => tracing::info!(
                    "shipped {} exchanges, {} session events, {} violations",
                    s.exchanges,
                    s.session_events,
                    s.violations
                ),
                Ok(_) => {}
                Err(e) => tracing::warn!("ship failed (will retry): {e:#}"),
            }
        }
        tick += 1;
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

/// Unsynced row counts (for `attestyx status`).
pub fn pending(conn: &Connection) -> Result<(i64, i64, i64)> {
    let q = |sql: &str| -> Result<i64> { Ok(conn.query_row(sql, [], |r| r.get(0)).optional()?.unwrap_or(0)) };
    Ok((
        q("SELECT count(*) FROM exchanges WHERE synced = 0")?,
        q("SELECT count(*) FROM session_events WHERE synced = 0 AND kind <> 'seen'")?,
        q("SELECT count(*) FROM violations WHERE synced = 0")?,
    ))
}

/// Download the organisation policy and cache it in `<data dir>/policy.json`
/// (the proxy and recorder read that file). Returns the policy version.
pub async fn fetch_policy(cfg: &ServerConfig) -> Result<i64> {
    let url = format!("{}/v1/policy", cfg.server_url);
    let resp = client()?
        .get(&url)
        .bearer_auth(&cfg.api_key)
        .timeout(Duration::from_secs(15))
        .send()
        .await
        .with_context(|| format!("cannot reach {url}"))?;
    let status = resp.status();
    if !status.is_success() {
        bail!("server refused policy request ({status})");
    }
    let raw: Value = serde_json::from_slice(&resp.bytes().await?).context("policy is not JSON")?;
    let version = raw.get("version").and_then(Value::as_i64).unwrap_or(0);
    let changed = crate::policy::current().map(|p| p.version) != Some(version);
    crate::policy::save(&raw)?;
    if changed {
        // (computed outside the macro: tracing brings its own `Value` into scope)
        let mode = raw.get("mode").and_then(Value::as_str).unwrap_or("?").to_string();
        let n = raw.get("entries").and_then(Value::as_array).map(Vec::len).unwrap_or(0);
        tracing::info!("policy v{version}: mode={mode}, {n} reviewed items");
    }
    Ok(version)
}

/// Daemon: refresh the policy every 60 s. On failure the cached copy stays
/// in force (and with no cached copy nothing is blocked).
pub async fn run_policy_refresher() {
    loop {
        if let Some(cfg) = load_config() {
            if let Err(e) = fetch_policy(&cfg).await {
                tracing::warn!("policy refresh failed (keeping cached policy): {e:#}");
            }
        }
        tokio::time::sleep(Duration::from_secs(60)).await;
    }
}
