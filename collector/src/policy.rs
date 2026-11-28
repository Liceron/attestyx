//! Organisation policy for skills, plugins and MCP servers.
//!
//! The server keeps a review state per (agent, kind, name):
//! `approved`, `denied`, or `unreviewed` (anything not listed).
//!
//! * report mode (default): requests always go through; loaded items that are
//!   denied are recorded as violations (and unreviewed ones too when
//!   `block_unreviewed` is set).
//! * block mode: a model request that loads a denied item (or an unreviewed
//!   one, if `block_unreviewed`) is answered locally with a policy error and
//!   never reaches the provider.
//!
//! Fail open: without a cached policy nothing is blocked.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::SystemTime;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::config;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Entry {
    pub agent: String,
    pub kind: String,
    pub name: String,
    pub state: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Policy {
    pub version: i64,
    pub mode: String,
    pub block_unreviewed: bool,
    pub entries: Vec<Entry>,
    #[serde(skip)]
    index: HashMap<(String, String, String), String>,
}

impl Policy {
    fn build_index(mut self) -> Self {
        self.index = self
            .entries
            .iter()
            .map(|e| ((e.agent.clone(), e.kind.clone(), e.name.clone()), e.state.clone()))
            .collect();
        self
    }

    pub fn blocking(&self) -> bool {
        self.mode == "block"
    }

    fn state_of(&self, agent: &str, kind: &str, name: &str) -> &str {
        self.index
            .get(&(agent.to_string(), kind.to_string(), name.to_string()))
            .map(String::as_str)
            .unwrap_or("unreviewed")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub kind: &'static str,
    pub name: String,
    pub state: String,
}

const KINDS: [(&str, &str); 3] = [("skills", "skill"), ("plugins", "plugin"), ("mcp_servers", "mcp_server")];

/// Items in `loaded` (from the extractor) that the policy flags.
pub fn evaluate(p: &Policy, agent: &str, loaded: &Value) -> Vec<Finding> {
    let mut out = Vec::new();
    for (field, kind) in KINDS {
        for name in loaded.get(field).and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str) {
            let state = p.state_of(agent, kind, name);
            if state == "denied" || (state == "unreviewed" && p.block_unreviewed) {
                out.push(Finding { kind, name: name.to_string(), state: state.to_string() });
            }
        }
    }
    out
}

pub fn cache_path() -> PathBuf {
    config::data_dir().join("policy.json")
}

static CACHE: Mutex<Option<(SystemTime, Policy)>> = Mutex::new(None);

/// Current cached policy (re-read when the file changes). None = no policy.
pub fn current() -> Option<Policy> {
    let path = cache_path();
    let mtime = std::fs::metadata(&path).and_then(|m| m.modified()).ok()?;
    let mut guard = CACHE.lock().ok()?;
    if let Some((t, p)) = guard.as_ref() {
        if *t == mtime {
            return Some(p.clone());
        }
    }
    let p: Policy = serde_json::from_slice(&std::fs::read(&path).ok()?).ok()?;
    let p = p.build_index();
    *guard = Some((mtime, p.clone()));
    Some(p)
}

pub fn save(raw: &Value) -> anyhow::Result<()> {
    let _: Policy = serde_json::from_value(raw.clone())?; // validate
    let path = cache_path();
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(raw)?)?;
    std::fs::rename(&tmp, &path)?;
    Ok(())
}

/// HTTP status for a blocked request, chosen per API so the agent shows the
/// message once instead of retrying (measured against the real agents):
/// Claude Code retries 400 but not 403; Codex retries 403/422 but not 400.
pub fn block_status(api_path: &str) -> u16 {
    if api_path.ends_with("/responses") || api_path.ends_with("/chat/completions") {
        400
    } else {
        403
    }
}

/// Error body in the provider's own format, so the agent shows the message
/// and does not retry.
pub fn block_response_body(api_path: &str, message: &str) -> Value {
    if api_path.ends_with("/messages") {
        json!({ "type": "error", "error": { "type": "permission_error", "message": message } })
    } else if api_path.to_ascii_lowercase().contains("generatecontent") {
        json!({ "error": { "code": 403, "message": message, "status": "PERMISSION_DENIED" } })
    } else {
        json!({ "error": { "message": message, "type": "invalid_request_error", "code": "attestyx_policy", "param": null } })
    }
}

pub fn block_message(findings: &[Finding]) -> String {
    let list: Vec<String> = findings
        .iter()
        .take(8)
        .map(|f| format!("{} '{}' ({})", f.kind.replace('_', " "), f.name, if f.state == "denied" { "not approved" } else { "not reviewed yet" }))
        .collect();
    let more = if findings.len() > 8 { format!(" and {} more", findings.len() - 8) } else { String::new() };
    format!(
        "Blocked by your organisation's Attestyx policy: {}{}. Disable or remove it, or ask your admin to approve it.",
        list.join(", "),
        more
    )
}

/// Deterministic id so the same finding in the same session is stored once.
pub fn violation_id(session: &str, agent: &str, f: &Finding, action: &str, version: i64) -> String {
    let key = format!("{session}|{agent}|{}|{}|{action}|{version}", f.kind, f.name);
    let mut h: u64 = 0xcbf29ce484222325;
    for b in key.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    format!("v-{h:016x}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pol(mode: &str, block_unreviewed: bool, entries: &[(&str, &str, &str, &str)]) -> Policy {
        Policy {
            version: 3,
            mode: mode.into(),
            block_unreviewed,
            entries: entries
                .iter()
                .map(|(a, k, n, s)| Entry { agent: a.to_string(), kind: k.to_string(), name: n.to_string(), state: s.to_string() })
                .collect(),
            index: HashMap::new(),
        }
        .build_index()
    }

    #[test]
    fn denied_and_unreviewed_rules() {
        let loaded = json!({"skills": ["review", "pdf"], "plugins": ["codex"], "mcp_servers": ["playwright"]});
        let p = pol("block", false, &[("claude", "skill", "pdf", "denied"), ("claude", "skill", "review", "approved")]);
        let f = evaluate(&p, "claude", &loaded);
        assert_eq!(f, vec![Finding { kind: "skill", name: "pdf".into(), state: "denied".into() }]);
        // Same names under another agent are separate entries.
        assert!(evaluate(&p, "codex", &loaded).is_empty());
        // block_unreviewed: everything not approved is flagged.
        let p = pol("block", true, &[("claude", "skill", "review", "approved")]);
        let names: Vec<_> = evaluate(&p, "claude", &loaded).into_iter().map(|f| f.name).collect();
        assert_eq!(names, vec!["pdf", "codex", "playwright"]);
    }

    #[test]
    fn block_bodies_match_provider_formats() {
        assert_eq!(block_response_body("/v1/messages", "m")["error"]["type"], "permission_error");
        assert_eq!(block_response_body("/backend-api/codex/responses", "m")["error"]["code"], "attestyx_policy");
        assert_eq!(block_response_body("/v1internal:streamGenerateContent", "m")["error"]["status"], "PERMISSION_DENIED");
        assert_eq!(block_status("/v1/messages"), 403);
        assert_eq!(block_status("/backend-api/codex/responses"), 400);
        assert_eq!(block_status("/v1/chat/completions"), 400);
        let f = Finding { kind: "mcp_server", name: "playwright".into(), state: "denied".into() };
        assert!(block_message(&[f.clone()]).contains("mcp server 'playwright' (not approved)"));
        assert_eq!(violation_id("s", "claude", &f, "blocked", 1), violation_id("s", "claude", &f, "blocked", 1));
        assert_ne!(violation_id("s", "claude", &f, "blocked", 1), violation_id("s2", "claude", &f, "blocked", 1));
    }
}
