//! Session-file reader. Coding agents already save every conversation on
//! disk; we tail those files and normalize each entry into `session_events`.
//!
//! Purpose: (1) coverage for sessions that did not go through the proxy,
//! (2) bypass detection — a session or request that appears on disk but was
//! never seen by the proxy.
//!
//! | agent    | location                                      | format          |
//! |----------|-----------------------------------------------|-----------------|
//! | claude   | ~/.claude/projects/<proj>/<session>.jsonl      | JSONL (tailed)  |
//! | codex    | ~/.codex/sessions/YYYY/MM/DD/rollout-*.jsonl   | JSONL (tailed)  |
//! | gemini   | ~/.gemini/tmp/<hash>/chats/session-*.json(l)   | JSONL or JSON   |
//! | opencode | ~/.local/share/opencode/opencode*.db           | SQLite          |
//! | grok     | ~/.grok/sessions/<cwd>/<session>/updates.jsonl | JSONL (ACP)     |
//! | antigravity | ~/.gemini/antigravity-cli/conversations/<id>.db (+ history.jsonl) | SQLite + protobuf |
//!
//! Claude and Codex were verified against live files. Gemini follows the
//! Gemini CLI 0.70 source; OpenCode and Grok follow Headroom's readers. Those
//! three are covered by fixture tests only.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use anyhow::Result;
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::Value;

use crate::config::Identity;

/// Lines larger than this are stored truncated in `raw` (some agents write
/// multi-megabyte snapshot lines). Full model traffic is in `exchanges`.
const MAX_RAW: usize = 256 * 1024;
/// Text fields are clipped for display/search; `raw` keeps the original.
const MAX_TEXT: usize = 16 * 1024;

#[derive(Debug, Default, Clone, PartialEq)]
pub struct Event {
    pub agent: &'static str,
    pub session_id: String,
    pub ts: Option<String>,
    pub kind: String,
    pub role: Option<String>,
    pub text: Option<String>,
    pub tool_name: Option<String>,
    pub tool_input: Option<String>,
    pub cwd: Option<String>,
    pub git_branch: Option<String>,
    pub model: Option<String>,
    pub request_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Options {
    /// Read existing history from the start instead of only new lines.
    pub backfill: bool,
    pub home: PathBuf,
}

pub struct Collector {
    conn: Connection,
    opts: Options,
    identity: Identity,
    started: SystemTime,
}

fn s(v: Option<&Value>) -> Option<String> {
    v.and_then(Value::as_str).map(str::to_string)
}

fn clip(t: &str, n: usize) -> String {
    if t.len() <= n {
        return t.to_string();
    }
    let mut end = n;
    while !t.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…[truncated]", &t[..end])
}

fn json_text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Array(a) => a
            .iter()
            .map(|b| b.get("text").and_then(Value::as_str).map(str::to_string).unwrap_or_else(|| json_text(b)))
            .collect::<Vec<_>>()
            .join("\n"),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

fn is_context_text(t: &str) -> bool {
    let t = t.trim_start();
    t.starts_with("<system-reminder>")
        || t.starts_with("<environment_context>")
        || t.starts_with("<session_context>")
        || t.starts_with("<user_instructions>")
        || t.starts_with("<permissions instructions>")
        || t.starts_with("# AGENTS.md instructions")
}

// ---------------------------------------------------------------------------
// Normalizers (pure functions, unit-tested)
// ---------------------------------------------------------------------------

pub fn normalize_claude(d: &Value, fallback_session: &str) -> Event {
    let mut e = Event {
        agent: "claude",
        session_id: s(d.get("sessionId")).unwrap_or_else(|| fallback_session.to_string()),
        ts: s(d.get("timestamp")),
        cwd: s(d.get("cwd")),
        git_branch: s(d.get("gitBranch")),
        request_id: s(d.get("requestId")),
        ..Default::default()
    };
    let ty = d.get("type").and_then(Value::as_str).unwrap_or("");
    let msg = d.get("message").cloned().unwrap_or(Value::Null);
    e.model = s(msg.get("model"));
    e.role = s(msg.get("role"));
    let content = msg.get("content").cloned().unwrap_or(Value::Null);
    match ty {
        "user" => {
            let blocks = content.as_array().cloned().unwrap_or_default();
            if let Some(tr) = blocks.iter().find(|b| b.get("type").and_then(Value::as_str) == Some("tool_result")) {
                e.kind = "tool_result".into();
                e.text = Some(clip(&json_text(tr.get("content").unwrap_or(&Value::Null)), MAX_TEXT));
                e.tool_name = s(tr.get("tool_use_id"));
            } else {
                let text = json_text(&content);
                e.kind = if d.get("isMeta").and_then(Value::as_bool) == Some(true) || is_context_text(&text) {
                    "context".into()
                } else if text.trim_start().starts_with("<command-name>") || text.trim_start().starts_with("<local-command") {
                    "command".into()
                } else {
                    "user_prompt".into()
                };
                e.text = Some(clip(&text, MAX_TEXT));
            }
        }
        "assistant" => {
            let blocks = content.as_array().cloned().unwrap_or_default();
            if let Some(tu) = blocks.iter().find(|b| b.get("type").and_then(Value::as_str) == Some("tool_use")) {
                e.kind = "tool_call".into();
                e.tool_name = s(tu.get("name"));
                e.tool_input = tu.get("input").map(|v| clip(&v.to_string(), MAX_TEXT));
            } else if blocks.iter().any(|b| b.get("type").and_then(Value::as_str) == Some("text")) {
                e.kind = "assistant_text".into();
                e.text = Some(clip(&json_text(&content), MAX_TEXT));
            } else if blocks.iter().any(|b| b.get("type").and_then(Value::as_str) == Some("thinking")) {
                e.kind = "thinking".into();
            } else {
                e.kind = "assistant_other".into();
            }
        }
        "" => e.kind = "other".into(),
        other => e.kind = format!("meta:{other}"),
    }
    e
}

/// Codex rollout file name: rollout-<timestamp>-<uuid>.jsonl
pub fn codex_session_from_path(path: &Path) -> String {
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
    // uuid = last 5 dash-separated groups
    let parts: Vec<&str> = stem.split('-').collect();
    if parts.len() >= 5 {
        parts[parts.len() - 5..].join("-")
    } else {
        stem.to_string()
    }
}

pub fn normalize_codex(d: &Value, session: &str) -> Event {
    let mut e = Event {
        agent: "codex",
        session_id: session.to_string(),
        ts: s(d.get("timestamp")),
        ..Default::default()
    };
    let ty = d.get("type").and_then(Value::as_str).unwrap_or("");
    let p = d.get("payload").cloned().unwrap_or(Value::Null);
    let pty = p.get("type").and_then(Value::as_str).unwrap_or("");
    match ty {
        "session_meta" => {
            e.kind = "meta:session".into();
            if let Some(id) = s(p.get("id")) {
                e.session_id = id;
            }
            e.cwd = s(p.get("cwd"));
            e.git_branch = s(p.pointer("/git/branch"));
            e.model = s(p.get("model"));
        }
        "turn_context" => {
            e.kind = "meta:turn_context".into();
            e.cwd = s(p.get("cwd"));
            e.model = s(p.get("model"));
        }
        "response_item" => match pty {
            "message" => {
                let role = s(p.get("role")).unwrap_or_default();
                let text = json_text(p.get("content").unwrap_or(&Value::Null));
                e.kind = match role.as_str() {
                    "user" if !is_context_text(&text) => "user_prompt",
                    "assistant" => "assistant_text",
                    _ => "context",
                }
                .into();
                e.role = Some(role);
                e.text = Some(clip(&text, MAX_TEXT));
            }
            "function_call" | "custom_tool_call" | "local_shell_call" => {
                e.kind = "tool_call".into();
                e.tool_name = s(p.get("name")).or_else(|| Some(pty.to_string()));
                e.tool_input = p
                    .get("arguments")
                    .or_else(|| p.get("input"))
                    .or_else(|| p.get("action"))
                    .map(|v| clip(&v.as_str().map(str::to_string).unwrap_or_else(|| v.to_string()), MAX_TEXT));
                e.request_id = s(p.get("call_id"));
            }
            t if t.ends_with("_output") => {
                e.kind = "tool_result".into();
                e.text = Some(clip(&json_text(p.get("output").unwrap_or(&Value::Null)), MAX_TEXT));
                e.request_id = s(p.get("call_id"));
            }
            "reasoning" => e.kind = "thinking".into(),
            other => e.kind = format!("meta:{other}"),
        },
        "event_msg" => e.kind = format!("event:{pty}"),
        "" => e.kind = "other".into(),
        other => e.kind = format!("meta:{other}"),
    }
    e
}

/// One Gemini CLI message. Handles both the API shape (`role` + `parts`)
/// and the chat-recording shape (`type` user|gemini + `content` + `toolCalls`).
pub fn normalize_gemini(d: &Value, session: &str) -> Event {
    let mut e = Event {
        agent: "gemini",
        session_id: s(d.get("sessionId")).unwrap_or_else(|| session.to_string()),
        ts: s(d.get("timestamp")),
        model: s(d.get("model")),
        ..Default::default()
    };
    let ty = d.get("type").and_then(Value::as_str).unwrap_or("");
    // Gemini CLI 0.70 JSONL: first line is the header
    // {sessionId, projectHash, startTime, kind, directories}; `$set` lines
    // patch it; every other line is a message record
    // {id, timestamp, type: user|gemini|info|error|warning, content, toolCalls?, model?}.
    if d.get("projectHash").is_some() && d.get("sessionId").is_some() && ty.is_empty() {
        e.kind = "meta:session".into();
        e.ts = s(d.get("startTime"));
        e.cwd = d.pointer("/directories/0").and_then(Value::as_str).map(str::to_string);
        return e;
    }
    if d.get("$set").is_some() {
        e.kind = "meta:update".into();
        return e;
    }
    if matches!(ty, "info" | "error" | "warning") {
        e.kind = format!("meta:{ty}");
        e.text = Some(clip(&json_text(d.get("content").unwrap_or(&Value::Null)), MAX_TEXT));
        return e;
    }
    if ty == "session_metadata" {
        e.kind = "meta:session".into();
        if let Some(id) = s(d.get("id")).or_else(|| s(d.get("session_id"))) {
            e.session_id = id;
        }
        return e;
    }
    let role = s(d.get("role")).unwrap_or_else(|| match ty {
        "gemini" | "model" => "model".into(),
        "user" => "user".into(),
        _ => String::new(),
    });
    e.role = (!role.is_empty()).then(|| role.clone());
    let parts = d.get("parts").and_then(Value::as_array).cloned().unwrap_or_default();
    let fcall = parts
        .iter()
        .find_map(|p| p.get("functionCall"))
        .cloned()
        .or_else(|| d.get("toolCalls").and_then(Value::as_array).and_then(|a| a.first().cloned()));
    let fresp = parts.iter().find_map(|p| p.get("functionResponse")).cloned();
    let text: String = if parts.is_empty() {
        json_text(d.get("content").unwrap_or(&Value::Null))
    } else {
        parts.iter().filter_map(|p| p.get("text").and_then(Value::as_str)).collect::<Vec<_>>().join("\n")
    };
    if let Some(fc) = fcall.filter(|_| role == "model") {
        e.kind = "tool_call".into();
        e.tool_name = s(fc.get("name"));
        e.tool_input = fc.get("args").map(|v| clip(&v.to_string(), MAX_TEXT));
        if !text.is_empty() {
            e.text = Some(clip(&text, MAX_TEXT));
        }
    } else if let Some(fr) = fresp {
        e.kind = "tool_result".into();
        e.tool_name = s(fr.get("name"));
        e.text = Some(clip(&json_text(fr.get("response").unwrap_or(&Value::Null)), MAX_TEXT));
    } else if role == "user" {
        e.kind = if is_context_text(&text) { "context" } else { "user_prompt" }.into();
        e.text = Some(clip(&text, MAX_TEXT));
    } else if role == "model" {
        e.kind = "assistant_text".into();
        e.text = Some(clip(&text, MAX_TEXT));
    } else {
        e.kind = if ty.is_empty() { "other".into() } else { format!("meta:{ty}") };
    }
    e
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            let hex = |c: u8| (c as char).to_digit(16);
            if let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2])) {
                out.push((h * 16 + l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Grok CLI writes ACP session updates:
/// `{"params":{"update":{"sessionUpdate": ..., ...}}}`.
pub fn normalize_grok(d: &Value, session: &str, cwd: Option<&str>) -> Event {
    let mut e = Event {
        agent: "grok",
        session_id: s(d.pointer("/params/sessionId")).unwrap_or_else(|| session.to_string()),
        cwd: cwd.map(str::to_string),
        ..Default::default()
    };
    let u = d.pointer("/params/update").cloned().unwrap_or(Value::Null);
    let text = || {
        u.pointer("/content/text")
            .and_then(Value::as_str)
            .map(str::to_string)
            .or_else(|| u.get("content").map(json_text))
            .unwrap_or_default()
    };
    match u.get("sessionUpdate").and_then(Value::as_str).unwrap_or("") {
        "user_message_chunk" => {
            e.kind = "user_prompt".into();
            e.role = Some("user".into());
            e.text = Some(clip(&text(), MAX_TEXT));
        }
        "agent_message_chunk" => {
            e.kind = "assistant_text".into();
            e.role = Some("assistant".into());
            e.text = Some(clip(&text(), MAX_TEXT));
        }
        "agent_thought_chunk" => e.kind = "thinking".into(),
        "tool_call" => {
            e.kind = "tool_call".into();
            e.tool_name = s(u.get("title")).or_else(|| s(u.get("kind")));
            e.tool_input = u.get("rawInput").map(|v| clip(&v.to_string(), MAX_TEXT));
            e.request_id = s(u.get("toolCallId"));
        }
        "tool_call_update" => {
            let status = u.get("status").and_then(Value::as_str).unwrap_or("");
            e.request_id = s(u.get("toolCallId"));
            if matches!(status, "completed" | "failed") {
                e.kind = "tool_result".into();
                let out = u.get("rawOutput").map(|o| {
                    ["output_for_prompt", "output", "FileContent"]
                        .iter()
                        .find_map(|k| o.get(*k).map(|v| v.get("content").map(json_text).unwrap_or_else(|| json_text(v))))
                        .unwrap_or_else(|| json_text(o))
                });
                e.text = out.or_else(|| u.get("content").map(json_text)).map(|t| clip(&t, MAX_TEXT));
            } else {
                e.kind = "meta:tool_call_update".into();
            }
        }
        "" => e.kind = "other".into(),
        other => e.kind = format!("meta:{other}"),
    }
    e
}

// ---------------------------------------------------------------------------
// Antigravity: SQLite per conversation, step payloads are protobuf. There is
// no published schema, so text is recovered by walking the protobuf wire
// format and keeping UTF-8 strings (best effort, verified on real files).
// ---------------------------------------------------------------------------

fn read_varint(b: &[u8], i: &mut usize) -> Option<u64> {
    let mut v: u64 = 0;
    for shift in (0..64).step_by(7) {
        let byte = *b.get(*i)?;
        *i += 1;
        v |= ((byte & 0x7f) as u64) << shift;
        if byte & 0x80 == 0 {
            return Some(v);
        }
    }
    None
}

/// Try to parse `b` as a protobuf message, pushing every string field found
/// (recursively). Returns false if `b` is not a well-formed message.
fn proto_strings(b: &[u8], depth: usize, out: &mut Vec<String>) -> bool {
    if depth > 12 {
        return false;
    }
    let mut i = 0;
    let mut found = Vec::new();
    while i < b.len() {
        let Some(key) = read_varint(b, &mut i) else { return false };
        let (field, wire) = (key >> 3, key & 7);
        if field == 0 {
            return false;
        }
        match wire {
            0 => {
                if read_varint(b, &mut i).is_none() {
                    return false;
                }
            }
            1 => i += 8,
            5 => i += 4,
            2 => {
                let Some(len) = read_varint(b, &mut i) else { return false };
                let len = len as usize;
                if i + len > b.len() {
                    return false;
                }
                let chunk = &b[i..i + len];
                i += len;
                let mut nested = Vec::new();
                if len > 1 && proto_strings(chunk, depth + 1, &mut nested) && !nested.is_empty() {
                    found.extend(nested);
                } else if let Ok(text) = std::str::from_utf8(chunk) {
                    let printable = text.chars().filter(|c| !c.is_control() || *c == '\n' || *c == '\t').count();
                    if !text.is_empty() && printable * 10 >= text.chars().count() * 9 {
                        found.push(text.to_string());
                    }
                }
            }
            _ => return false,
        }
        if i > b.len() {
            return false;
        }
    }
    out.extend(found);
    true
}

fn looks_like_id(s: &str) -> bool {
    let t = s.trim();
    t.len() >= 8
        && !t.contains(' ')
        && t.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | ':' | '.' | '/' | '=' | '+'))
        && !t.starts_with('/')
        && !t.contains("://")
}

/// Human-readable strings of a step: ids, hashes and tiny tokens removed.
fn antigravity_texts(payload: &[u8]) -> Vec<String> {
    let mut all = Vec::new();
    if !proto_strings(payload, 0, &mut all) {
        return vec![];
    }
    let mut seen = std::collections::BTreeSet::new();
    all.into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| s.chars().count() >= 3 && !looks_like_id(s) && seen.insert(s.clone()))
        .collect()
}

/// Normalize one Antigravity step. Step types seen on real files:
/// 14 = user input, 15 = model turn, others = tool steps (e.g. 132 =
/// run_command, whose input is a JSON string with "CommandLine").
pub fn normalize_antigravity_step(step_type: i64, payload: &[u8], session: &str) -> Event {
    let texts = antigravity_texts(payload);
    let mut e = Event { agent: "antigravity", session_id: session.to_string(), ..Default::default() };
    let longest = |v: &[String]| v.iter().max_by_key(|t| t.len()).cloned();
    match step_type {
        14 => {
            e.kind = "user_prompt".into();
            e.role = Some("user".into());
            // The step also holds permission patterns like `read_file(/path)`
            // and `execute_url(*)`. Prefer real sentences (with spaces); the
            // typed prompt is stored twice, so take the longest.
            let is_pattern = |t: &str| {
                let t = t.trim();
                t.ends_with(')') && t.find('(').is_some_and(|i| t[..i].chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
            };
            let candidates: Vec<String> =
                texts.iter().filter(|t| !t.starts_with('{') && !is_pattern(t)).cloned().collect();
            let sentences: Vec<String> = candidates.iter().filter(|t| t.contains(' ')).cloned().collect();
            e.text = longest(if sentences.is_empty() { &candidates } else { &sentences }).map(|t| clip(&t, MAX_TEXT));
        }
        15 => {
            e.kind = "assistant_text".into();
            e.role = Some("assistant".into());
            e.text = longest(&texts.iter().filter(|t| t.contains(' ')).cloned().collect::<Vec<_>>()).map(|t| clip(&t, MAX_TEXT));
        }
        other => {
            e.kind = "tool_call".into();
            let json_arg = texts.iter().find(|t| t.trim_start().starts_with('{')).cloned();
            e.tool_name = json_arg
                .as_ref()
                .and_then(|j| serde_json::from_str::<Value>(j).ok())
                .and_then(|v| {
                    if v.get("CommandLine").is_some() {
                        Some("run_command".to_string())
                    } else {
                        v.get("toolSummary").and_then(Value::as_str).map(str::to_string)
                    }
                })
                .or_else(|| Some(format!("step_{other}")));
            e.tool_input = json_arg.map(|t| clip(&t, MAX_TEXT));
        }
    }
    e
}

// ---------------------------------------------------------------------------
// VS Code chat sessions
// ---------------------------------------------------------------------------

/// `workspace.json` next to chatSessions: {"folder": "file:///path"}.
fn vscode_workspace_folder(ws_dir: &Path) -> Option<String> {
    let v: Value = serde_json::from_slice(&std::fs::read(ws_dir.join("workspace.json")).ok()?).ok()?;
    let uri = v.get("folder").or_else(|| v.get("workspace")).and_then(Value::as_str)?;
    Some(percent_decode(uri.strip_prefix("file://").unwrap_or(uri)))
}

/// Rebuild a VS Code chat session from `.json` (full object) or `.jsonl`
/// (mutation log: {kind:0,v} initial, {kind:1,k,v} set, {kind:2,k,v,i}
/// push/truncate, {kind:3,k} delete).
pub fn vscode_session_state(text: &str) -> Option<Value> {
    let t = text.trim_start();
    if !t.starts_with("{\"kind\"") {
        return serde_json::from_str(text).ok();
    }
    let mut state: Option<Value> = None;
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let Ok(op) = serde_json::from_str::<Value>(line) else { continue };
        let kind = op.get("kind").and_then(Value::as_i64).unwrap_or(-1);
        if kind == 0 {
            state = op.get("v").cloned();
            continue;
        }
        let Some(root) = state.as_mut() else { continue };
        let path: Vec<Value> = op.get("k").and_then(Value::as_array).cloned().unwrap_or_default();
        let Some((last, parents)) = path.split_last() else { continue };
        let seg = |v: &Value| match v {
            Value::String(k) => Some(k.replace('~', "~0").replace('/', "~1")),
            Value::Number(n) => Some(n.to_string()),
            _ => None,
        };
        let Some(parent_ptr) = parents.iter().map(|p| seg(p).map(|s| format!("/{s}"))).collect::<Option<String>>() else { continue };
        let Some(parent) = root.pointer_mut(&parent_ptr) else { continue };
        let slot: Option<&mut Value> = match (last, parent) {
            (Value::String(k), Value::Object(m)) => Some(m.entry(k.clone()).or_insert(Value::Null)),
            (Value::Number(i), Value::Array(a)) => a.get_mut(i.as_u64().unwrap_or(u64::MAX) as usize),
            _ => None,
        };
        let Some(slot) = slot else { continue };
        match kind {
            1 => *slot = op.get("v").cloned().unwrap_or(Value::Null),
            3 => *slot = Value::Null,
            2 => {
                if !slot.is_array() {
                    *slot = Value::Array(vec![]);
                }
                let arr = slot.as_array_mut().unwrap();
                if let Some(i) = op.get("i").and_then(Value::as_u64) {
                    arr.truncate(i as usize);
                }
                if let Some(items) = op.get("v").and_then(Value::as_array) {
                    arr.extend(items.iter().cloned());
                }
            }
            _ => {}
        }
    }
    state
}

/// Events from one VS Code chat session: per request, the prompt (pos
/// idx*1000), the reply text (+1) and each tool invocation (+2..).
pub fn vscode_session_events(text: &str, folder: Option<&str>) -> Vec<(i64, Event)> {
    let Some(sess) = vscode_session_state(text) else { return vec![] };
    let session_id = s(sess.get("sessionId")).unwrap_or_default();
    let mut out = Vec::new();
    let requests = sess.get("requests").and_then(Value::as_array).cloned().unwrap_or_default();
    for (i, req) in requests.iter().enumerate() {
        let base = i as i64 * 1000;
        let ts = req.get("timestamp").and_then(Value::as_i64).and_then(chrono::DateTime::from_timestamp_millis).map(|t| t.to_rfc3339());
        let model = s(req.get("modelId"));
        let agent_id = req.pointer("/agent/id").and_then(Value::as_str).map(str::to_string);
        let mk = |kind: &str| Event {
            agent: "vscode",
            session_id: session_id.clone(),
            ts: ts.clone(),
            kind: kind.into(),
            cwd: folder.map(str::to_string),
            model: model.clone(),
            request_id: s(req.get("requestId")),
            ..Default::default()
        };
        let prompt = req
            .pointer("/message/text")
            .and_then(Value::as_str)
            .map(str::to_string)
            .or_else(|| req.get("message").and_then(Value::as_str).map(str::to_string));
        if let Some(p) = prompt {
            let mut e = mk("user_prompt");
            e.role = Some("user".into());
            e.text = Some(clip(&p, MAX_TEXT));
            e.tool_name = agent_id.clone(); // chat participant, e.g. github.copilot.editsAgent
            out.push((base, e));
        }
        let parts = req.get("response").and_then(Value::as_array).cloned().unwrap_or_default();
        let mut reply = String::new();
        let mut tool_n = 0;
        for part in &parts {
            match part.get("kind").and_then(Value::as_str) {
                None | Some("markdownContent") => {
                    let v = part.get("value").or_else(|| part.pointer("/content/value"));
                    if let Some(t) = v.and_then(Value::as_str) {
                        reply.push_str(t);
                    }
                }
                Some("toolInvocationSerialized") | Some("toolInvocation") => {
                    let mut e = mk("tool_call");
                    e.tool_name = s(part.get("toolId"));
                    // toolSpecificData (e.g. a terminal command) when present,
                    // else the human-readable invocation/past-tense message
                    // (a string or a MarkdownString {value}).
                    let msg = |k: &str| {
                        part.get(k)
                            .and_then(|m| m.as_str().map(str::to_string).or_else(|| m.get("value").and_then(Value::as_str).map(str::to_string)))
                            .filter(|t| !t.is_empty())
                    };
                    let input = part
                        .get("toolSpecificData")
                        .filter(|v| !v.is_null())
                        .map(Value::to_string)
                        .or_else(|| msg("invocationMessage"))
                        .or_else(|| msg("pastTenseMessage"));
                    e.tool_input = input.map(|t| clip(&t, MAX_TEXT));
                    out.push((base + 2 + tool_n, e));
                    tool_n += 1;
                }
                _ => {}
            }
        }
        if !reply.is_empty() {
            let mut e = mk("assistant_text");
            e.role = Some("assistant".into());
            e.text = Some(clip(&reply, MAX_TEXT));
            out.push((base + 1, e));
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Cursor
// ---------------------------------------------------------------------------

/// A SQLite value stored as TEXT or BLOB, as bytes.
fn value_bytes(v: rusqlite::types::ValueRef<'_>) -> Option<Vec<u8>> {
    match v {
        rusqlite::types::ValueRef::Text(t) | rusqlite::types::ValueRef::Blob(t) => Some(t.to_vec()),
        _ => None,
    }
}

/// Stable 63-bit position for a string key (FNV-1a), so updated rows
/// replace their earlier version.
fn stable_pos(key: &str) -> i64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in key.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    (h >> 1) as i64
}

pub fn normalize_cursor_bubble(key: &str, v: &Value, headers: &std::collections::HashMap<String, Value>) -> Option<Event> {
    let rest = key.strip_prefix("bubbleId:")?;
    let (composer, bubble) = rest.split_once(':')?;
    let header = headers.get(composer);
    let mut e = Event {
        agent: "cursor",
        session_id: composer.to_string(),
        request_id: Some(bubble.to_string()),
        ts: s(v.get("createdAt")).or_else(|| {
            v.get("createdAt").and_then(Value::as_i64).and_then(chrono::DateTime::from_timestamp_millis).map(|t| t.to_rfc3339())
        }),
        model: v
            .pointer("/modelInfo/modelName")
            .or_else(|| header.and_then(|h| h.pointer("/modelConfig/modelName")))
            .and_then(Value::as_str)
            .map(str::to_string),
        ..Default::default()
    };
    let text = s(v.get("text")).unwrap_or_default();
    match v.get("type").and_then(Value::as_i64) {
        Some(1) => {
            e.kind = "user_prompt".into();
            e.role = Some("user".into());
            e.text = Some(clip(&text, MAX_TEXT));
        }
        Some(2) => {
            e.role = Some("assistant".into());
            if let Some(tf) = v.get("toolFormerData").filter(|t| t.is_object()) {
                e.kind = "tool_call".into();
                e.tool_name = s(tf.get("name")).or_else(|| tf.get("tool").map(Value::to_string));
                e.tool_input = tf
                    .get("rawArgs")
                    .or_else(|| tf.get("params"))
                    .map(|a| clip(&a.as_str().map(str::to_string).unwrap_or_else(|| a.to_string()), MAX_TEXT));
                if !text.is_empty() {
                    e.text = Some(clip(&text, MAX_TEXT));
                }
            } else if text.is_empty() {
                e.kind = "thinking".into();
            } else {
                e.kind = "assistant_text".into();
                e.text = Some(clip(&text, MAX_TEXT));
            }
        }
        _ => return None,
    }
    Some(e)
}

/// One OpenCode `part` row (data JSON) with its message's data JSON.
pub fn normalize_opencode(part: &Value, message: &Value, session: &str) -> Event {
    let mut e = Event {
        agent: "opencode",
        session_id: session.to_string(),
        role: s(message.get("role")),
        model: s(message.get("modelID")),
        cwd: s(message.pointer("/path/cwd")),
        ..Default::default()
    };
    match part.get("type").and_then(Value::as_str).unwrap_or("") {
        "text" => {
            let text = s(part.get("text")).unwrap_or_default();
            e.kind = if e.role.as_deref() == Some("user") { "user_prompt" } else { "assistant_text" }.into();
            e.text = Some(clip(&text, MAX_TEXT));
        }
        "tool" => {
            e.kind = "tool_call".into();
            e.tool_name = s(part.get("tool"));
            e.request_id = s(part.get("callID"));
            e.tool_input = part.pointer("/state/input").map(|v| clip(&v.to_string(), MAX_TEXT));
            e.text = part.pointer("/state/output").map(|v| clip(&json_text(v), MAX_TEXT));
        }
        "reasoning" => e.kind = "thinking".into(),
        other => e.kind = format!("meta:{other}"),
    }
    e
}

// ---------------------------------------------------------------------------
// Collector
// ---------------------------------------------------------------------------

fn walk(dir: &Path, depth: usize, out: &mut Vec<PathBuf>, keep: &dyn Fn(&Path) -> bool) {
    if depth == 0 {
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for entry in rd.flatten() {
        let p = entry.path();
        let Ok(ft) = entry.file_type() else { continue };
        if ft.is_dir() {
            walk(&p, depth - 1, out, keep);
        } else if ft.is_file() && keep(&p) {
            out.push(p);
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Agent {
    Claude,
    Codex,
    Gemini,
    Grok,
}

impl Collector {
    pub fn new(conn: Connection, opts: Options) -> Self {
        Self { conn, opts, identity: Identity::detect(), started: SystemTime::now() }
    }

    fn session_files(&self) -> Vec<(Agent, PathBuf)> {
        let mut files = Vec::new();
        let home = &self.opts.home;
        let mut v = Vec::new();
        walk(&home.join(".claude/projects"), 6, &mut v, &|p| p.extension().is_some_and(|e| e == "jsonl"));
        files.extend(v.drain(..).map(|p| (Agent::Claude, p)));
        walk(&home.join(".codex/sessions"), 5, &mut v, &|p| p.extension().is_some_and(|e| e == "jsonl"));
        files.extend(v.drain(..).map(|p| (Agent::Codex, p)));
        // ~/.gemini/tmp/<project-hash>/chats/session-*.jsonl, plus sub-agent
        // sessions in chats/<parent-session>/<session-id>.jsonl.
        walk(&home.join(".gemini/tmp"), 5, &mut v, &|p| {
            let in_chats = p.components().any(|c| c.as_os_str() == "chats");
            in_chats && p.extension().is_some_and(|e| e == "json" || e == "jsonl")
        });
        files.extend(v.drain(..).map(|p| (Agent::Gemini, p)));
        let grok_home = std::env::var_os("GROK_HOME").map(PathBuf::from).unwrap_or_else(|| home.join(".grok"));
        walk(&grok_home.join("sessions"), 3, &mut v, &|p| p.file_name().is_some_and(|n| n == "updates.jsonl"));
        files.extend(v.drain(..).map(|p| (Agent::Grok, p)));
        files
    }

    /// One pass over all sources. Returns the number of new events stored.
    pub fn poll(&mut self) -> Result<usize> {
        let mut n = 0;
        for (agent, path) in self.session_files() {
            let res = if agent == Agent::Gemini && path.extension().is_some_and(|e| e == "json") {
                self.poll_json_snapshot(&path)
            } else {
                self.poll_jsonl(agent, &path)
            };
            match res {
                Ok(k) => n += k,
                Err(e) => tracing::debug!("skip {}: {e:#}", path.display()),
            }
        }
        match self.poll_opencode() {
            Ok(k) => n += k,
            Err(e) => tracing::debug!("opencode: {e:#}"),
        }
        match self.poll_antigravity() {
            Ok(k) => n += k,
            Err(e) => tracing::debug!("antigravity: {e:#}"),
        }
        match self.poll_vscode_chat() {
            Ok(k) => n += k,
            Err(e) => tracing::debug!("vscode chat: {e:#}"),
        }
        match self.poll_cursor() {
            Ok(k) => n += k,
            Err(e) => tracing::debug!("cursor: {e:#}"),
        }
        Ok(n)
    }

    fn offset_of(&self, key: &str) -> Result<Option<(u64, i64, u64)>> {
        Ok(self
            .conn
            .query_row("SELECT offset, line_no, size FROM file_offsets WHERE path = ?1", [key], |r| {
                Ok((r.get::<_, i64>(0)? as u64, r.get::<_, i64>(1)?, r.get::<_, i64>(2)? as u64))
            })
            .optional()?)
    }

    fn set_offset(&self, key: &str, offset: u64, line_no: i64, size: u64) -> Result<()> {
        self.conn.execute(
            "INSERT INTO file_offsets(path, offset, line_no, size, updated_at) VALUES (?1,?2,?3,?4,?5)
             ON CONFLICT(path) DO UPDATE SET offset=excluded.offset, line_no=excluded.line_no,
                 size=excluded.size, updated_at=excluded.updated_at",
            params![key, offset as i64, line_no, size as i64, chrono::Utc::now().to_rfc3339()],
        )?;
        Ok(())
    }

    /// First sight of a source: read from the start if backfilling or if it
    /// was created/modified after the collector started; otherwise skip the
    /// existing history.
    fn start_from_beginning(&self, path: &Path) -> bool {
        if self.opts.backfill {
            return true;
        }
        std::fs::metadata(path)
            .and_then(|m| m.created().or_else(|_| m.modified()))
            .map(|t| t >= self.started)
            .unwrap_or(false)
    }

    fn poll_jsonl(&mut self, agent: Agent, path: &Path) -> Result<usize> {
        use std::io::{Read, Seek, SeekFrom};
        let key = path.to_string_lossy().to_string();
        let size = std::fs::metadata(path)?.len();
        // Position of each event = byte offset of its line in the file. That
        // is unique and stable, and costs nothing to compute when history is
        // skipped (no need to count lines in multi-GB histories).
        let offset = match self.offset_of(&key)? {
            Some((off, _, _)) if size >= off => off,
            Some(_) => 0, // truncated or rewritten: start over
            None if self.start_from_beginning(path) => 0,
            None => {
                let end = last_newline_end(path, size)?;
                self.set_offset(&key, end, 0, size)?;
                return Ok(0);
            }
        };
        if size == offset {
            return Ok(0);
        }
        let mut f = std::fs::File::open(path)?;
        f.seek(SeekFrom::Start(offset))?;
        let mut buf = Vec::with_capacity((size - offset) as usize);
        f.take(size - offset).read_to_end(&mut buf)?;
        // Only whole lines; a partial last line is read next time.
        let Some(last_nl) = buf.iter().rposition(|c| *c == b'\n') else { return Ok(0) };
        let complete = &buf[..=last_nl];

        // Grok: <sessions>/<url-encoded cwd>/<session-id>/updates.jsonl
        let grok_cwd = (agent == Agent::Grok)
            .then(|| path.parent().and_then(Path::parent).and_then(Path::file_name))
            .flatten()
            .map(|n| percent_decode(&n.to_string_lossy()));
        let fallback_session = match agent {
            Agent::Codex => codex_session_from_path(path),
            Agent::Grok => path.parent().and_then(Path::file_name).map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(),
            _ => path.file_stem().and_then(|s| s.to_str()).unwrap_or("").trim_start_matches("session-").to_string(),
        };
        // Gemini writes the session id only in the header line; remember it
        // across polls by looking at what was stored for this file before.
        let mut file_session: Option<String> = self
            .conn
            .query_row(
                "SELECT session_id FROM session_events WHERE source_file = ?1 AND kind = 'meta:session' LIMIT 1",
                [&key],
                |r| r.get(0),
            )
            .optional()?;
        let tx = self.conn.transaction()?;
        let mut stored = 0;
        let mut pos = offset;
        for line in complete.split(|c| *c == b'\n') {
            let line_pos = pos as i64;
            pos += line.len() as u64 + 1;
            if line.is_empty() {
                continue;
            }
            let Ok(d) = serde_json::from_slice::<Value>(line) else { continue };
            let ev = match agent {
                Agent::Claude => normalize_claude(&d, &fallback_session),
                Agent::Codex => normalize_codex(&d, &fallback_session),
                Agent::Gemini => normalize_gemini(&d, &fallback_session),
                Agent::Grok => normalize_grok(&d, &fallback_session, grok_cwd.as_deref()),
            };
            let mut ev = ev;
            if ev.kind == "meta:session" {
                file_session = Some(ev.session_id.clone());
            } else if agent == Agent::Gemini && d.get("sessionId").is_none() {
                if let Some(sid) = &file_session {
                    ev.session_id = sid.clone();
                }
            }
            let raw = String::from_utf8_lossy(line);
            stored += insert_event(&tx, &ev, &key, line_pos, &clip(&raw, MAX_RAW), &self.identity)?;
        }
        tx.commit()?;
        self.set_offset(&key, offset + complete.len() as u64, 0, size)?;
        Ok(stored)
    }

    /// Whole-file JSON (older Gemini CLI): re-parse when it changes. The
    /// offset row's line_no remembers how many messages were already
    /// processed, so only new messages are stored.
    fn poll_json_snapshot(&mut self, path: &Path) -> Result<usize> {
        let key = path.to_string_lossy().to_string();
        let size = std::fs::metadata(path)?.len();
        let prev = self.offset_of(&key)?;
        if prev.map(|p| p.2) == Some(size) {
            return Ok(0);
        }
        let data: Value = serde_json::from_slice(&std::fs::read(path)?)?;
        let session = s(data.get("sessionId"))
            .or_else(|| s(data.get("id")))
            .unwrap_or_else(|| path.file_stem().and_then(|s| s.to_str()).unwrap_or("").to_string());
        let messages = match &data {
            Value::Array(a) => a.clone(),
            Value::Object(_) => data
                .get("messages")
                .or_else(|| data.get("history"))
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default(),
            _ => vec![],
        };
        let already = match prev {
            Some((_, done, _)) => done.max(0) as usize,
            None if self.start_from_beginning(path) => 0,
            None => messages.len(),
        };
        let tx = self.conn.transaction()?;
        let mut stored = 0;
        for (i, m) in messages.iter().enumerate().skip(already) {
            let ev = normalize_gemini(m, &session);
            stored += insert_event(&tx, &ev, &key, i as i64 + 1, &clip(&m.to_string(), MAX_RAW), &self.identity)?;
        }
        tx.commit()?;
        self.set_offset(&key, size, messages.len() as i64, size)?;
        Ok(stored)
    }

    fn poll_opencode(&mut self) -> Result<usize> {
        let dir = self.opts.home.join(".local/share/opencode");
        let db = ["opencode.db", "opencode-local.db"]
            .iter()
            .map(|n| dir.join(n))
            .filter(|p| p.exists())
            .max_by_key(|p| std::fs::metadata(p).and_then(|m| m.modified()).ok());
        let Some(db) = db else { return Ok(0) };
        let key = format!("{}#part", db.display());
        let src = Connection::open_with_flags(&db, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let max_rowid: i64 = src.query_row("SELECT COALESCE(MAX(rowid),0) FROM part", [], |r| r.get(0))?;
        let last = match self.offset_of(&key)? {
            Some((off, _, _)) => off as i64,
            None if self.opts.backfill => 0,
            None => {
                self.set_offset(&key, max_rowid as u64, max_rowid, max_rowid as u64)?;
                return Ok(0);
            }
        };
        let mut stmt = src.prepare(
            "SELECT p.rowid, m.session_id, p.data, m.data FROM part p JOIN message m ON p.message_id = m.id
             WHERE p.rowid > ?1 ORDER BY p.rowid LIMIT 5000",
        )?;
        let rows: Vec<(i64, String, String, String)> = stmt
            .query_map([last], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
            .collect::<rusqlite::Result<_>>()?;
        let tx = self.conn.transaction()?;
        let mut stored = 0;
        let mut max_seen = last;
        for (rowid, session, pdata, mdata) in rows {
            let part: Value = serde_json::from_str(&pdata).unwrap_or(Value::Null);
            let msg: Value = serde_json::from_str(&mdata).unwrap_or(Value::Null);
            let ev = normalize_opencode(&part, &msg, &session);
            stored += insert_event(&tx, &ev, &key, rowid, &clip(&pdata, MAX_RAW), &self.identity)?;
            max_seen = rowid;
        }
        tx.commit()?;
        self.set_offset(&key, max_seen as u64, max_seen, max_rowid as u64)?;
        Ok(stored)
    }

    fn antigravity_dir(&self) -> PathBuf {
        self.opts.home.join(".gemini/antigravity-cli")
    }

    /// Conversations: one SQLite file per conversation, steps keyed by idx.
    /// History: JSONL of interactive prompts (print mode does not write it).
    fn poll_antigravity(&mut self) -> Result<usize> {
        let dir = self.antigravity_dir();
        let mut n = 0;
        let history = dir.join("history.jsonl");
        if history.exists() {
            n += self.poll_antigravity_history(&history)?;
        }
        // CLI: ~/.gemini/antigravity-cli; IDE: ~/.gemini/antigravity (the
        // Electron app's data dir is the lowercased app name; verified).
        let ide_dir = self.opts.home.join(".gemini/antigravity");
        for (conv_dir, agent) in [(dir.join("conversations"), "antigravity"), (ide_dir.join("conversations"), "antigravity-ide")] {
            let Ok(rd) = std::fs::read_dir(&conv_dir) else { continue };
            for entry in rd.flatten() {
                let path = entry.path();
                if path.extension().is_none_or(|e| e != "db") {
                    continue;
                }
                match self.poll_antigravity_conversation(&path, agent) {
                    Ok(k) => n += k,
                    Err(e) => tracing::debug!("skip {}: {e:#}", path.display()),
                }
            }
        }
        Ok(n)
    }

    fn poll_antigravity_conversation(&mut self, path: &Path, agent: &'static str) -> Result<usize> {
        let key = path.to_string_lossy().to_string();
        let meta = std::fs::metadata(path)?;
        // size + mtime (WAL writes may not change the main file's size)
        let mtime = meta.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_secs()).unwrap_or(0);
        let wal = std::fs::metadata(path.with_extension("db-wal")).map(|m| m.len()).unwrap_or(0);
        let stamp = meta.len() ^ (mtime << 20) ^ (wal << 1);
        let prev = self.offset_of(&key)?;
        if prev.map(|p| p.2) == Some(stamp) {
            return Ok(0);
        }
        let last_idx = match prev {
            Some((_, idx, _)) => idx,
            None if self.start_from_beginning(path) => -1,
            None => {
                // Existing history: remember the current last step only.
                let src = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
                let max: i64 = src.query_row("SELECT COALESCE(MAX(idx), -1) FROM steps", [], |r| r.get(0))?;
                self.set_offset(&key, 0, max, stamp)?;
                return Ok(0);
            }
        };
        let session = path.file_stem().and_then(|s| s.to_str()).unwrap_or("").to_string();
        let src = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let cwd: Option<String> = src
            .query_row("SELECT data FROM trajectory_metadata_blob LIMIT 1", [], |r| r.get::<_, Vec<u8>>(0))
            .optional()?
            .and_then(|b| {
                let mut v = Vec::new();
                proto_strings(&b, 0, &mut v);
                v.into_iter().find_map(|s| s.strip_prefix("file://").map(str::to_string))
            });
        let ts = chrono::DateTime::<chrono::Utc>::from(meta.modified()?).to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let mut stmt = src.prepare("SELECT idx, step_type, step_payload FROM steps WHERE idx > ?1 ORDER BY idx")?;
        let rows: Vec<(i64, i64, Option<Vec<u8>>)> =
            stmt.query_map([last_idx], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect::<rusqlite::Result<_>>()?;
        let tx = self.conn.transaction()?;
        let mut stored = 0;
        let mut max_idx = last_idx;
        for (idx, step_type, payload) in rows {
            let payload = payload.unwrap_or_default();
            let mut ev = normalize_antigravity_step(step_type, &payload, &session);
            ev.agent = agent;
            ev.cwd = cwd.clone();
            ev.ts = Some(ts.clone());
            let raw = serde_json::json!({ "step_type": step_type, "texts": antigravity_texts(&payload) }).to_string();
            stored += insert_event(&tx, &ev, &key, idx, &clip(&raw, MAX_RAW), &self.identity)?;
            max_idx = idx;
        }
        tx.commit()?;
        self.set_offset(&key, 0, max_idx, stamp)?;
        Ok(stored)
    }

    fn poll_antigravity_history(&mut self, path: &Path) -> Result<usize> {
        use std::io::{Read, Seek, SeekFrom};
        let key = path.to_string_lossy().to_string();
        let size = std::fs::metadata(path)?.len();
        let offset = match self.offset_of(&key)? {
            Some((off, _, _)) if size >= off => off,
            Some(_) => 0,
            None if self.opts.backfill => 0,
            None => {
                let end = last_newline_end(path, size)?;
                self.set_offset(&key, end, 0, size)?;
                return Ok(0);
            }
        };
        if size == offset {
            return Ok(0);
        }
        let mut f = std::fs::File::open(path)?;
        f.seek(SeekFrom::Start(offset))?;
        let mut buf = Vec::new();
        f.take(size - offset).read_to_end(&mut buf)?;
        let Some(last_nl) = buf.iter().rposition(|c| *c == b'\n') else { return Ok(0) };
        let complete = &buf[..=last_nl];
        let tx = self.conn.transaction()?;
        let mut stored = 0;
        let mut pos = offset;
        for line in complete.split(|c| *c == b'\n') {
            let line_pos = pos as i64;
            pos += line.len() as u64 + 1;
            let Ok(d) = serde_json::from_slice::<Value>(line) else { continue };
            let ev = Event {
                agent: "antigravity",
                session_id: s(d.get("conversationId")).unwrap_or_else(|| "history".into()),
                ts: d.get("timestamp").and_then(Value::as_i64).and_then(chrono::DateTime::from_timestamp_millis).map(|t| t.to_rfc3339()),
                kind: if d.get("type").and_then(Value::as_str) == Some("slash_command") { "command".into() } else { "user_prompt".into() },
                role: Some("user".into()),
                text: s(d.get("display")).map(|t| clip(&t, MAX_TEXT)),
                cwd: s(d.get("workspace")),
                ..Default::default()
            };
            stored += insert_event(&tx, &ev, &key, line_pos, &clip(&String::from_utf8_lossy(line), MAX_RAW), &self.identity)?;
        }
        tx.commit()?;
        self.set_offset(&key, offset + complete.len() as u64, 0, size)?;
        Ok(stored)
    }

    // -----------------------------------------------------------------
    // VS Code chat (GitHub Copilot Chat and any other chat participant).
    // Stored by VS Code itself (ChatSessionStore), per workspace:
    //   <userdata>/User/workspaceStorage/<ws>/chatSessions/<session>.json|.jsonl
    //   <userdata>/User/globalStorage/emptyWindowChatSessions/<session>.json|.jsonl
    // .json = full session; .jsonl = mutation log (kind 0 full value, 1 set,
    // 2 push, 3 delete) replayed to the current state. Format taken from
    // VS Code's shipped workbench code; verified on real VS Code 1.147 with a
    // test chat participant (prompt, reply, toolInvocationSerialized).
    // VS Code writes a session when it is disposed or on periodic state
    // saves, not during shutdown.
    // Requests are upserted, so a response that grows is updated in place.
    // -----------------------------------------------------------------

    fn vscode_user_dirs(&self) -> Vec<PathBuf> {
        let h = &self.opts.home;
        let mut roots = Vec::new();
        for product in ["Code", "Code - Insiders", "VSCodium"] {
            roots.push(h.join(".config").join(product).join("User"));
            roots.push(h.join("Library/Application Support").join(product).join("User"));
            roots.push(h.join("AppData/Roaming").join(product).join("User"));
        }
        // VS Code Remote-SSH / WSL server side
        roots.push(h.join(".vscode-server/data/User"));
        roots.push(h.join(".vscode-server-insiders/data/User"));
        roots.into_iter().filter(|p| p.is_dir()).collect()
    }

    fn poll_vscode_chat(&mut self) -> Result<usize> {
        let mut files: Vec<(PathBuf, Option<String>)> = Vec::new();
        for user in self.vscode_user_dirs() {
            if let Ok(rd) = std::fs::read_dir(user.join("workspaceStorage")) {
                for ws in rd.flatten() {
                    let folder = vscode_workspace_folder(&ws.path());
                    let mut v = Vec::new();
                    walk(&ws.path().join("chatSessions"), 1, &mut v, &|p| p.extension().is_some_and(|e| e == "json" || e == "jsonl"));
                    files.extend(v.into_iter().map(|p| (p, folder.clone())));
                }
            }
            for sub in ["emptyWindowChatSessions", "transferredChatSessions"] {
                let mut v = Vec::new();
                walk(&user.join("globalStorage").join(sub), 1, &mut v, &|p| p.extension().is_some_and(|e| e == "json" || e == "jsonl"));
                files.extend(v.into_iter().map(|p| (p, None)));
            }
        }
        // When both forms exist for one session, the log is newer.
        let jsonl: std::collections::HashSet<PathBuf> =
            files.iter().filter(|(p, _)| p.extension().is_some_and(|e| e == "jsonl")).map(|(p, _)| p.with_extension("")).collect();
        let mut n = 0;
        for (path, folder) in files {
            if path.extension().is_some_and(|e| e == "json") && jsonl.contains(&path.with_extension("")) {
                continue;
            }
            match self.poll_snapshot_file(&path, |text| vscode_session_events(text, folder.as_deref())) {
                Ok(k) => n += k,
                Err(e) => tracing::debug!("skip {}: {e:#}", path.display()),
            }
        }
        Ok(n)
    }

    /// Re-parse a whole-session file when its size/mtime changes and upsert
    /// every event (pos = stable index from the parser).
    fn poll_snapshot_file(&mut self, path: &Path, parse: impl Fn(&str) -> Vec<(i64, Event)>) -> Result<usize> {
        let key = path.to_string_lossy().to_string();
        let meta = std::fs::metadata(path)?;
        let mtime = meta.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_millis() as u64).unwrap_or(0);
        let stamp = meta.len() ^ (mtime << 16);
        let prev = self.offset_of(&key)?;
        if prev.map(|p| p.2) == Some(stamp) {
            return Ok(0);
        }
        if prev.is_none() && !self.start_from_beginning(path) {
            // existing history: remember it, store nothing
            self.set_offset(&key, 0, 0, stamp)?;
            return Ok(0);
        }
        let text = std::fs::read_to_string(path)?;
        let events = parse(&text);
        let tx = self.conn.transaction()?;
        let mut changed = 0;
        for (pos, ev) in &events {
            let raw = serde_json::json!({ "source": "snapshot", "kind": ev.kind }).to_string();
            changed += upsert_event(&tx, ev, &key, *pos, &raw, &self.identity)?;
        }
        tx.commit()?;
        self.set_offset(&key, 0, events.len() as i64, stamp)?;
        Ok(changed)
    }

    // -----------------------------------------------------------------
    // Cursor: <userdata>/User/globalStorage/state.vscdb, table cursorDiskKV
    // (key TEXT UNIQUE ON CONFLICT REPLACE, value BLOB):
    //   composerData:<composerId>             chat header (name, createdAt, model)
    //   bubbleId:<composerId>:<bubbleId>      one message: type 1 = user,
    //                                         2 = AI; text; toolFormerData
    // REPLACE gives an updated row a new rowid, so rows past the last rowid
    // seen are new or changed. Path, table and composerData key verified on
    // real Cursor 3.31 (logged out); bubble rows need a logged-in chat to
    // verify. New "NAL" chats also keep agent state in agentKv:blob:* rows
    // encrypted with the chat's blobEncryptionKey; those are not decoded.
    // -----------------------------------------------------------------

    fn cursor_dbs(&self) -> Vec<PathBuf> {
        let h = &self.opts.home;
        [
            h.join(".config/Cursor/User/globalStorage/state.vscdb"),
            h.join("Library/Application Support/Cursor/User/globalStorage/state.vscdb"),
            h.join("AppData/Roaming/Cursor/User/globalStorage/state.vscdb"),
        ]
        .into_iter()
        .filter(|p| p.is_file())
        .collect()
    }

    fn poll_cursor(&mut self) -> Result<usize> {
        let mut n = 0;
        for db in self.cursor_dbs() {
            match self.poll_cursor_db(&db) {
                Ok(k) => n += k,
                Err(e) => tracing::debug!("cursor {}: {e:#}", db.display()),
            }
        }
        Ok(n)
    }

    fn poll_cursor_db(&mut self, db: &Path) -> Result<usize> {
        let key = format!("{}#cursorDiskKV", db.display());
        let src = Connection::open_with_flags(db, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        src.busy_timeout(Duration::from_secs(2))?;
        let has_table: bool = src
            .query_row("SELECT 1 FROM sqlite_master WHERE type='table' AND name='cursorDiskKV'", [], |_| Ok(true))
            .optional()?
            .unwrap_or(false);
        if !has_table {
            return Ok(0);
        }
        let max_rowid: i64 = src.query_row("SELECT COALESCE(MAX(rowid),0) FROM cursorDiskKV", [], |r| r.get(0))?;
        let last = match self.offset_of(&key)? {
            Some((off, _, _)) => off as i64,
            None if self.opts.backfill => 0,
            None => {
                self.set_offset(&key, max_rowid as u64, 0, max_rowid as u64)?;
                return Ok(0);
            }
        };
        if max_rowid <= last {
            return Ok(0);
        }
        let mut stmt = src.prepare(
            "SELECT rowid, key, value FROM cursorDiskKV WHERE key LIKE 'bubbleId:%' AND rowid > ?1 ORDER BY rowid LIMIT 20000",
        )?;
        let rows: Vec<(i64, String, Option<Vec<u8>>)> =
            stmt.query_map([last], |r| Ok((r.get(0)?, r.get(1)?, value_bytes(r.get_ref(2)?))))?.collect::<rusqlite::Result<_>>()?;
        // Chat headers (model, title) for every chat touched in this batch.
        let mut headers: std::collections::HashMap<String, Value> = std::collections::HashMap::new();
        for (_, k, _) in &rows {
            let Some(composer) = k.strip_prefix("bubbleId:").and_then(|r| r.split(':').next()) else { continue };
            if headers.contains_key(composer) {
                continue;
            }
            let v = src
                .query_row("SELECT value FROM cursorDiskKV WHERE key = ?1", [format!("composerData:{composer}")], |r| {
                    Ok(value_bytes(r.get_ref(0)?))
                })
                .optional()?
                .flatten()
                .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
                .unwrap_or(Value::Null);
            headers.insert(composer.to_string(), v);
        }
        let tx = self.conn.transaction()?;
        let mut changed = 0;
        let mut max_seen = last;
        for (rowid, k, value) in rows {
            max_seen = max_seen.max(rowid);
            let Some(v) = value.and_then(|b| serde_json::from_slice::<Value>(&b).ok()) else { continue };
            let Some(ev) = normalize_cursor_bubble(&k, &v, &headers) else { continue };
            changed += upsert_event(&tx, &ev, &key, stable_pos(&k), &clip(&v.to_string(), MAX_RAW), &self.identity)?;
        }
        tx.commit()?;
        // Everything up to max_seen is handled; if the batch limit was not hit,
        // non-bubble rows up to max_rowid are done too.
        let done = if (max_seen - last) < 20000 { max_rowid } else { max_seen };
        self.set_offset(&key, done as u64, 0, max_rowid as u64)?;
        Ok(changed)
    }

    pub fn run_forever(&mut self, interval: Duration) -> Result<()> {
        loop {
            match self.poll() {
                Ok(n) if n > 0 => tracing::info!("collected {n} session events"),
                Ok(_) => {}
                Err(e) => tracing::warn!("collector pass failed: {e:#}"),
            }
            std::thread::sleep(interval);
        }
    }
}

/// End offset of the last complete line, reading only the file's tail.
fn last_newline_end(path: &Path, size: u64) -> Result<u64> {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = std::fs::File::open(path)?;
    let mut end = size;
    while end > 0 {
        let start = end.saturating_sub(64 * 1024);
        f.seek(SeekFrom::Start(start))?;
        let mut buf = vec![0u8; (end - start) as usize];
        f.read_exact(&mut buf)?;
        if let Some(i) = buf.iter().rposition(|c| *c == b'\n') {
            return Ok(start + i as u64 + 1);
        }
        end = start;
    }
    Ok(0)
}

fn insert_event(
    conn: &Connection,
    e: &Event,
    source: &str,
    pos: i64,
    raw: &str,
    id: &Identity,
) -> Result<usize> {
    Ok(conn.execute(
        "INSERT OR IGNORE INTO session_events
            (agent, session_id, source_file, pos, ts, kind, role, text, tool_name, tool_input,
             cwd, git_branch, model, request_id, raw, os_user, host)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17)",
        params![
            e.agent, e.session_id, source, pos, e.ts, e.kind, e.role, e.text, e.tool_name,
            e.tool_input, e.cwd, e.git_branch, e.model, e.request_id, raw, id.os_user, id.host
        ],
    )?)
}

/// Insert or update (snapshot sources whose entries change over time).
fn upsert_event(conn: &Connection, e: &Event, source: &str, pos: i64, raw: &str, id: &Identity) -> Result<usize> {
    Ok(conn.execute(
        "INSERT INTO session_events
            (agent, session_id, source_file, pos, ts, kind, role, text, tool_name, tool_input,
             cwd, git_branch, model, request_id, raw, os_user, host)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17)
         ON CONFLICT(source_file, pos) DO UPDATE SET
            ts=excluded.ts, kind=excluded.kind, role=excluded.role, text=excluded.text,
            tool_name=excluded.tool_name, tool_input=excluded.tool_input, cwd=excluded.cwd,
            model=excluded.model, request_id=excluded.request_id, raw=excluded.raw, synced=0,
            rev=session_events.rev + 1
         WHERE coalesce(session_events.text,'') <> coalesce(excluded.text,'')
            OR coalesce(session_events.tool_input,'') <> coalesce(excluded.tool_input,'')
            OR session_events.kind <> excluded.kind",
        params![
            e.agent, e.session_id, source, pos, e.ts, e.kind, e.role, e.text, e.tool_name,
            e.tool_input, e.cwd, e.git_branch, e.model, e.request_id, raw, id.os_user, id.host
        ],
    )?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn claude_lines() {
        let u = json!({"type":"user","sessionId":"s1","cwd":"/w","gitBranch":"main",
            "message":{"role":"user","content":"fix the bug"}});
        let e = normalize_claude(&u, "x");
        assert_eq!((e.kind.as_str(), e.session_id.as_str(), e.text.as_deref()), ("user_prompt", "s1", Some("fix the bug")));
        let a = json!({"type":"assistant","sessionId":"s1","requestId":"req_1",
            "message":{"model":"m","content":[{"type":"tool_use","name":"Bash","input":{"command":"ls"}}]}});
        let e = normalize_claude(&a, "x");
        assert_eq!((e.kind.as_str(), e.tool_name.as_deref(), e.request_id.as_deref()), ("tool_call", Some("Bash"), Some("req_1")));
        let r = json!({"type":"user","message":{"content":[{"type":"tool_result","tool_use_id":"t","content":"a.txt"}]}});
        assert_eq!(normalize_claude(&r, "x").kind, "tool_result");
        assert_eq!(normalize_claude(&json!({"type":"attachment"}), "x").kind, "meta:attachment");
    }

    #[test]
    fn codex_lines() {
        let p = Path::new("/x/rollout-2026-11-20T18-05-30-01a1fa22-b84a-7c40-b544-bb71d0df7a8e.jsonl");
        assert_eq!(codex_session_from_path(p), "01a1fa22-b84a-7c40-b544-bb71d0df7a8e");
        let m = json!({"type":"response_item","payload":{"type":"message","role":"user","content":[{"type":"input_text","text":"hi"}]}});
        assert_eq!(normalize_codex(&m, "s").kind, "user_prompt");
        let c = json!({"type":"response_item","payload":{"type":"custom_tool_call","name":"exec","input":"ls","call_id":"c1"}});
        let e = normalize_codex(&c, "s");
        assert_eq!((e.kind.as_str(), e.tool_name.as_deref(), e.tool_input.as_deref()), ("tool_call", Some("exec"), Some("ls")));
    }

    #[test]
    fn gemini_both_shapes() {
        let api = json!({"role":"model","parts":[{"functionCall":{"name":"run_shell_command","args":{"command":"ls"}}}]});
        let e = normalize_gemini(&api, "s");
        assert_eq!((e.kind.as_str(), e.tool_name.as_deref()), ("tool_call", Some("run_shell_command")));
        let rec = json!({"type":"user","content":"hello","timestamp":"t"});
        assert_eq!(normalize_gemini(&rec, "s").kind, "user_prompt");
        let rec = json!({"type":"gemini","content":"hi there"});
        assert_eq!(normalize_gemini(&rec, "s").kind, "assistant_text");
    }

    #[test]
    fn gemini_070_jsonl_session_id_carried_from_header() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join(".gemini/tmp/abc123/chats");
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("session-2026-11-20T10-00-ab12cd.jsonl");
        std::fs::write(
            &f,
            concat!(
                "{\"sessionId\":\"real-sid\",\"projectHash\":\"abc123\",\"startTime\":\"t0\",\"kind\":\"main\",\"directories\":[\"/w\"]}\n",
                "{\"id\":\"m1\",\"timestamp\":\"t1\",\"type\":\"user\",\"content\":[{\"text\":\"list files\"}]}\n"
            ),
        )
        .unwrap();
        let mut c = collector(tmp.path(), true);
        assert_eq!(c.poll().unwrap(), 2);
        let mut data = std::fs::read(&f).unwrap();
        data.extend_from_slice(b"{\"id\":\"m2\",\"timestamp\":\"t2\",\"type\":\"gemini\",\"model\":\"gemini-x\",\"content\":\"\",\"toolCalls\":[{\"id\":\"c1\",\"name\":\"run_shell_command\",\"args\":{\"command\":\"ls\"},\"status\":\"success\",\"timestamp\":\"t2\"}]}\n");
        std::fs::write(&f, data).unwrap();
        assert_eq!(c.poll().unwrap(), 1);
        let rows: Vec<(String, String, Option<String>)> = c
            .conn
            .prepare("SELECT session_id, kind, tool_name FROM session_events ORDER BY pos")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .map(|r| r.unwrap())
            .collect();
        assert!(rows.iter().all(|r| r.0 == "real-sid"), "{rows:?}");
        assert_eq!(rows[1].1, "user_prompt");
        assert_eq!((rows[2].1.as_str(), rows[2].2.as_deref()), ("tool_call", Some("run_shell_command")));
    }

    #[test]
    fn percent_decoding() {
        assert_eq!(percent_decode("%2Fhome%2Fdev"), "/home/dev");
        assert_eq!(percent_decode("a%2"), "a%2");
        assert_eq!(percent_decode("%E0%AE%A4"), "த");
        assert_eq!(percent_decode("ok%zz"), "ok%zz");
    }

    #[test]
    fn grok_acp_updates() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join(".grok/sessions/%2Fhome%2Fdev%2Fapp/sess-9");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("updates.jsonl"),
            concat!(
                "{\"params\":{\"update\":{\"sessionUpdate\":\"user_message_chunk\",\"content\":{\"type\":\"text\",\"text\":\"fix tests\"}}}}\n",
                "{\"params\":{\"update\":{\"sessionUpdate\":\"tool_call\",\"toolCallId\":\"t1\",\"title\":\"bash\",\"rawInput\":{\"command\":\"cargo test\"}}}}\n",
                "{\"params\":{\"update\":{\"sessionUpdate\":\"tool_call_update\",\"toolCallId\":\"t1\",\"status\":\"completed\",\"rawOutput\":{\"output\":\"ok\"}}}}\n"
            ),
        )
        .unwrap();
        let mut c = collector(tmp.path(), true);
        assert_eq!(c.poll().unwrap(), 3);
        let rows: Vec<(String, String, Option<String>, Option<String>, Option<String>)> = c
            .conn
            .prepare("SELECT session_id, kind, tool_name, text, cwd FROM session_events ORDER BY pos")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))
            .unwrap()
            .map(|r| r.unwrap())
            .collect();
        assert_eq!(rows[0].0, "sess-9");
        assert_eq!(rows[0].4.as_deref(), Some("/home/dev/app"));
        assert_eq!((rows[0].1.as_str(), rows[0].3.as_deref()), ("user_prompt", Some("fix tests")));
        assert_eq!((rows[1].1.as_str(), rows[1].2.as_deref()), ("tool_call", Some("bash")));
        assert_eq!((rows[2].1.as_str(), rows[2].3.as_deref()), ("tool_result", Some("ok")));
    }

    /// Minimal protobuf encoder for tests: field 1 = string.
    fn pb_str(field: u8, s: &[u8]) -> Vec<u8> {
        let mut v = vec![(field << 3) | 2];
        let mut len = s.len();
        loop {
            let byte = (len & 0x7f) as u8;
            len >>= 7;
            if len == 0 {
                v.push(byte);
                break;
            }
            v.push(byte | 0x80);
        }
        v.extend_from_slice(s);
        v
    }

    #[test]
    fn antigravity_steps_from_protobuf() {
        let inner = [
            pb_str(1, b"d10fadf6-b32b-414b-8fcf-52920acb3978"),
            pb_str(2, b"list the files please"),
            pb_str(4, b"read_file(/home/ubuntu/some/very/long/workspace/path/name)"),
            pb_str(5, b"execute_url(*)"),
        ]
        .concat();
        let payload = [pb_str(3, &inner), vec![0x20, 0x05]].concat(); // nested msg + varint field 4
        let e = normalize_antigravity_step(14, &payload, "conv-1");
        assert_eq!((e.kind.as_str(), e.text.as_deref()), ("user_prompt", Some("list the files please")));
        let tool = pb_str(1, br#"{"CommandLine":"ls -la","toolSummary":"List files"}"#);
        let e = normalize_antigravity_step(132, &tool, "conv-1");
        assert_eq!((e.kind.as_str(), e.tool_name.as_deref()), ("tool_call", Some("run_command")));
        assert!(e.tool_input.unwrap().contains("ls -la"));
        assert!(normalize_antigravity_step(14, b"\xff\xff", "c").text.is_none());
    }

    #[test]
    fn antigravity_conversation_db_is_read_incrementally() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join(".gemini/antigravity-cli/conversations");
        std::fs::create_dir_all(&dir).unwrap();
        let db = Connection::open(dir.join("9e99926a-5a91-4261-b081-d9e272f9e46c.db")).unwrap();
        db.execute_batch("CREATE TABLE steps (idx integer primary key, step_type integer, step_payload blob);
                          CREATE TABLE trajectory_metadata_blob (id text, data blob);").unwrap();
        db.execute("INSERT INTO trajectory_metadata_blob VALUES ('main', ?1)", [pb_str(1, b"file:///home/dev/app")]).unwrap();
        db.execute("INSERT INTO steps VALUES (0, 14, ?1)", [pb_str(1, b"fix the failing test")]).unwrap();
        let mut c = collector(tmp.path(), true);
        assert_eq!(c.poll().unwrap(), 1);
        db.execute("INSERT INTO steps VALUES (1, 132, ?1)", [pb_str(1, br#"{"CommandLine":"cargo test"}"#)]).unwrap();
        // make sure the change stamp moves even within the same second
        std::fs::write(dir.join("9e99926a-5a91-4261-b081-d9e272f9e46c.db-wal"), b"x").unwrap();
        assert_eq!(c.poll().unwrap(), 1);
        let rows: Vec<(String, String, Option<String>)> = c
            .conn
            .prepare("SELECT session_id, kind, cwd FROM session_events WHERE agent='antigravity' ORDER BY pos")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .map(|r| r.unwrap())
            .collect();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].0, "9e99926a-5a91-4261-b081-d9e272f9e46c");
        assert_eq!(rows[0].2.as_deref(), Some("/home/dev/app"));
        assert_eq!(rows[1].1, "tool_call");
    }

    #[test]
    fn vscode_jsonl_log_replays_and_extracts() {
        // Shapes from VS Code's ChatSessionStore / ChatModel.toJSON.
        let initial = json!({"kind":0,"v":{"version":3,"sessionId":"s-1","creationDate":1,"requests":[]}});
        let push = json!({"kind":2,"k":["requests"],"v":[{
            "requestId":"r-1","timestamp":1795200000000_i64,"modelId":"copilot/gpt-5",
            "agent":{"id":"github.copilot.editsAgent"},
            "message":{"text":"add a test","parts":[]},
            "response":[{"value":"Sure, "}]}]});
        let set = json!({"kind":1,"k":["requests",0,"response"],"v":[
            {"value":"Sure, adding it."},
            {"kind":"toolInvocationSerialized","toolId":"copilot_runInTerminal","toolSpecificData":{"command":"cargo test"}}]});
        let text = format!("{initial}\n{push}\n{set}\n");
        let ev = vscode_session_events(&text, Some("/w"));
        let kinds: Vec<_> = ev.iter().map(|(p, e)| (*p, e.kind.as_str())).collect();
        assert_eq!(kinds, vec![(0, "user_prompt"), (2, "tool_call"), (1, "assistant_text")]);
        assert_eq!(ev[0].1.text.as_deref(), Some("add a test"));
        assert_eq!(ev[0].1.tool_name.as_deref(), Some("github.copilot.editsAgent"));
        assert_eq!(ev[1].1.tool_name.as_deref(), Some("copilot_runInTerminal"));
        assert_eq!(ev[2].1.text.as_deref(), Some("Sure, adding it."));
        assert!(ev.iter().all(|(_, e)| e.session_id == "s-1" && e.cwd.as_deref() == Some("/w")));
        // flat .json form
        let flat = json!({"sessionId":"s-2","requests":[{"message":{"text":"hi"},"response":[{"value":"hello"}]}]});
        assert_eq!(vscode_session_events(&flat.to_string(), None).len(), 2);
    }

    #[test]
    fn vscode_reader_upserts_growing_response() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join(".config/Code/User/workspaceStorage/abc");
        std::fs::create_dir_all(ws.join("chatSessions")).unwrap();
        std::fs::write(ws.join("workspace.json"), r#"{"folder":"file:///home/dev/my%20app"}"#).unwrap();
        let f = ws.join("chatSessions/s-1.json");
        std::fs::write(&f, json!({"sessionId":"s-1","requests":[{"message":{"text":"q"},"response":[{"value":"par"}]}]}).to_string()).unwrap();
        let mut c = collector(tmp.path(), true);
        assert_eq!(c.poll().unwrap(), 2);
        std::thread::sleep(Duration::from_millis(20));
        std::fs::write(&f, json!({"sessionId":"s-1","requests":[{"message":{"text":"q"},"response":[{"value":"partial answer, now complete"}]}]}).to_string()).unwrap();
        assert_eq!(c.poll().unwrap(), 1); // only the reply changed
        let (text, cwd): (String, String) = c
            .conn
            .query_row("SELECT text, cwd FROM session_events WHERE kind='assistant_text'", [], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap();
        assert_eq!((text.as_str(), cwd.as_str()), ("partial answer, now complete", "/home/dev/my app"));
    }

    #[test]
    fn cursor_bubbles_from_state_vscdb() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join(".config/Cursor/User/globalStorage");
        std::fs::create_dir_all(&dir).unwrap();
        let db = Connection::open(dir.join("state.vscdb")).unwrap();
        db.execute_batch("CREATE TABLE cursorDiskKV (key TEXT UNIQUE ON CONFLICT REPLACE, value BLOB);").unwrap();
        let put = |k: &str, v: Value| db.execute("INSERT INTO cursorDiskKV VALUES (?1, ?2)", params![k, v.to_string()]).unwrap();
        put("composerData:c1", json!({"composerId":"c1","name":"Fix tests","modelConfig":{"modelName":"claude-x"}}));
        put("bubbleId:c1:b1", json!({"type":1,"bubbleId":"b1","text":"why do tests fail?","createdAt":"2026-11-21T00:00:00Z"}));
        put("bubbleId:c1:b2", json!({"type":2,"bubbleId":"b2","text":"","toolFormerData":{"name":"run_terminal_cmd","rawArgs":"{\"command\":\"cargo test\"}"}}));
        put("bubbleId:c1:b3", json!({"type":2,"bubbleId":"b3","text":"A missing import."}));
        put("agentKv:blob:xyz", json!("ignored"));
        let mut c = collector(tmp.path(), true);
        assert_eq!(c.poll().unwrap(), 3);
        // Cursor rewrites a bubble (REPLACE -> new rowid): it is updated, not duplicated.
        put("bubbleId:c1:b3", json!({"type":2,"bubbleId":"b3","text":"A missing import in lib.rs."}));
        assert_eq!(c.poll().unwrap(), 1);
        assert_eq!(c.poll().unwrap(), 0);
        let rows: Vec<(String, String, Option<String>, Option<String>, Option<String>)> = c
            .conn
            .prepare("SELECT session_id, kind, text, tool_name, model FROM session_events WHERE agent='cursor' ORDER BY id")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))
            .unwrap()
            .map(|r| r.unwrap())
            .collect();
        assert_eq!(rows.len(), 3);
        assert_eq!((rows[0].1.as_str(), rows[0].2.as_deref()), ("user_prompt", Some("why do tests fail?")));
        assert_eq!((rows[1].1.as_str(), rows[1].3.as_deref()), ("tool_call", Some("run_terminal_cmd")));
        assert_eq!(rows[2].2.as_deref(), Some("A missing import in lib.rs."));
        assert!(rows.iter().all(|r| r.0 == "c1" && r.4.as_deref() == Some("claude-x")));
    }

    #[test]
    fn opencode_parts() {
        let e = normalize_opencode(&json!({"type":"text","text":"hey"}), &json!({"role":"user"}), "ses");
        assert_eq!(e.kind, "user_prompt");
        let e = normalize_opencode(
            &json!({"type":"tool","tool":"bash","callID":"c","state":{"input":{"command":"ls"},"output":"a"}}),
            &json!({"role":"assistant","modelID":"m"}),
            "ses",
        );
        assert_eq!((e.kind.as_str(), e.tool_name.as_deref(), e.model.as_deref()), ("tool_call", Some("bash"), Some("m")));
    }

    fn collector(home: &Path, backfill: bool) -> Collector {
        let conn = crate::store::open(&home.join("attestyx.db")).unwrap();
        Collector::new(conn, Options { backfill, home: home.to_path_buf() })
    }

    #[test]
    fn tails_jsonl_incrementally_and_skips_partial_lines() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join(".claude/projects/-w");
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("s1.jsonl");
        std::fs::write(&f, "{\"type\":\"user\",\"message\":{\"content\":\"one\"}}\n{\"type\":\"user\",\"mess").unwrap();
        let mut c = collector(tmp.path(), true);
        assert_eq!(c.poll().unwrap(), 1);
        // finish the partial line and add another
        let mut data = std::fs::read(&f).unwrap();
        data.extend_from_slice(b"age\":{\"content\":\"two\"}}\n");
        std::fs::write(&f, data).unwrap();
        assert_eq!(c.poll().unwrap(), 1);
        assert_eq!(c.poll().unwrap(), 0);
        let texts: Vec<String> = c
            .conn
            .prepare("SELECT text FROM session_events ORDER BY pos")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .map(|r| r.unwrap())
            .collect();
        assert_eq!(texts, vec!["one", "two"]);
    }

    #[test]
    fn gemini_json_snapshot_stores_only_new_messages() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join(".gemini/tmp/abc/chats");
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("session-1.json");
        std::fs::write(&f, r#"{"sessionId":"g1","messages":[{"type":"user","content":"a"}]}"#).unwrap();
        let mut c = collector(tmp.path(), true);
        assert_eq!(c.poll().unwrap(), 1);
        std::fs::write(&f, r#"{"sessionId":"g1","messages":[{"type":"user","content":"a"},{"type":"gemini","content":"b"}]}"#).unwrap();
        assert_eq!(c.poll().unwrap(), 1);
        let sid: String = c.conn.query_row("SELECT DISTINCT session_id FROM session_events", [], |r| r.get(0)).unwrap();
        assert_eq!(sid, "g1");
    }

    #[test]
    fn opencode_db_is_polled_by_rowid() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join(".local/share/opencode");
        std::fs::create_dir_all(&dir).unwrap();
        let db = Connection::open(dir.join("opencode.db")).unwrap();
        db.execute_batch(
            "CREATE TABLE message (id TEXT PRIMARY KEY, session_id TEXT, data TEXT);
             CREATE TABLE part (id TEXT PRIMARY KEY, message_id TEXT, data TEXT);
             INSERT INTO message VALUES ('m1','ses1','{\"role\":\"user\"}');
             INSERT INTO part VALUES ('p1','m1','{\"type\":\"text\",\"text\":\"hello\"}');",
        )
        .unwrap();
        let mut c = collector(tmp.path(), true);
        assert_eq!(c.poll().unwrap(), 1);
        db.execute("INSERT INTO part VALUES ('p2','m1','{\"type\":\"text\",\"text\":\"again\"}')", []).unwrap();
        assert_eq!(c.poll().unwrap(), 1);
        assert_eq!(c.poll().unwrap(), 0);
    }

    #[test]
    fn without_backfill_existing_history_is_skipped() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join(".codex/sessions/2026/11/20");
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("rollout-2026-11-20T00-00-00-01a1fa22-b84a-7c40-b544-bb71d0df7a8e.jsonl");
        std::fs::write(&f, "{\"type\":\"session_meta\",\"payload\":{\"id\":\"x\"}}\n").unwrap();
        // pretend the collector started after the file was written
        let mut c = collector(tmp.path(), false);
        c.started = SystemTime::now() + Duration::from_secs(60);
        assert_eq!(c.poll().unwrap(), 0);
        let mut data = std::fs::read(&f).unwrap();
        data.extend_from_slice(b"{\"type\":\"response_item\",\"payload\":{\"type\":\"message\",\"role\":\"user\",\"content\":\"new\"}}\n");
        std::fs::write(&f, data).unwrap();
        assert_eq!(c.poll().unwrap(), 1);
        let pos: i64 = c.conn.query_row("SELECT pos FROM session_events", [], |r| r.get(0)).unwrap();
        assert_eq!(pos, "{\"type\":\"session_meta\",\"payload\":{\"id\":\"x\"}}\n".len() as i64);
    }
}
