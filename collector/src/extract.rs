//! Turns a recorded request/response pair into a small summary: the user's
//! prompt, the model's reply, tool calls, and what was *loaded* into the
//! agent (tools, MCP servers, skills). The loaded inventory is what the later
//! skill/plugin blocking phase will act on.
//!
//! Extraction is best effort and never affects traffic: unknown shapes just
//! produce fewer fields.

use std::collections::BTreeSet;

use serde_json::{json, Map, Value};

/// Pick the extractor by API shape (path), not by provider: xAI, Mistral,
/// Kimi, Copilot and others speak the same OpenAI/Anthropic wire formats.
pub fn summarize(_provider: &str, path: &str, req: &[u8], resp: &[u8]) -> Option<Value> {
    let req_json: Option<Value> = serde_json::from_slice(req).ok();
    let base_path = path.split('?').next().unwrap_or(path);
    if base_path.ends_with("/messages") {
        Some(anthropic(req_json.as_ref()?, resp))
    } else if base_path.ends_with("/responses") {
        Some(openai_responses(req_json.as_ref()?, resp))
    } else if base_path.ends_with("/chat/completions") {
        Some(openai_chat(req_json.as_ref()?, resp))
    } else if base_path.to_ascii_lowercase().contains("generatecontent") {
        // generateContent, streamGenerateContent, and Code Assist's
        // /v1internal:streamGenerateContent.
        let mut v = gemini(req_json.as_ref()?, resp);
        if v.get("model").is_none() {
            // Gemini API puts the model in the URL: /models/<model>:method
            if let Some(m) = base_path.split("/models/").nth(1).and_then(|r| r.split(':').next()) {
                v["model"] = json!(m);
            }
        }
        Some(v)
    } else {
        None
    }
}

/// Which coding agent sent a request, from its user-agent header.
pub fn agent_from_user_agent(ua: &str) -> Option<&'static str> {
    let u = ua.to_ascii_lowercase();
    let table: &[(&str, &str)] = &[
        ("claude-cli/", "claude"),
        ("claude-code/", "claude"),
        ("codex_exec/", "codex"),
        ("codex_cli_rs/", "codex"),
        ("codex", "codex"),
        ("antigravity", "antigravity"),
        ("geminicli/", "gemini"),
        ("gemini-cli", "gemini"),
        ("opencode/", "opencode"),
        ("copilot", "copilot"),
        ("grok-shell", "grok"),
        ("mistral-vibe", "vibe"),
        ("aider", "aider"),
        ("goose", "goose"),
        ("openhands", "openhands"),
        ("kimi", "kimi"),
        ("cline", "cline"),
        ("openclaw", "openclaw"),
    ];
    table.iter().find(|(k, _)| u.contains(k)).map(|(_, a)| *a)
}

/// Short human-readable line for `attestyx log`.
pub fn one_line(s: &Value) -> String {
    let mut parts = Vec::new();
    if let Some(m) = s.get("model").and_then(Value::as_str) {
        parts.push(m.to_string());
    }
    if let Some(k) = s.get("kind").and_then(Value::as_str) {
        parts.push(k.to_string());
    }
    if let Some(p) = s.get("prompt").and_then(Value::as_str) {
        parts.push(format!("prompt={:?}", clip(p, 60)));
    }
    if let Some(r) = s.get("reply_text").and_then(Value::as_str) {
        if !r.is_empty() {
            parts.push(format!("reply={:?}", clip(r, 60)));
        }
    }
    if let Some(tc) = s.get("tool_calls").and_then(Value::as_array) {
        if !tc.is_empty() {
            let names: Vec<_> = tc.iter().filter_map(|t| t.get("name").and_then(Value::as_str)).collect();
            parts.push(format!("tools_called={}", names.join(",")));
        }
    }
    if let Some(l) = s.get("loaded") {
        let n = |k: &str| l.get(k).and_then(Value::as_array).map(|a| a.len()).unwrap_or(0);
        parts.push(format!("loaded: {} tools, {} mcp, {} skills", n("tools"), n("mcp_servers"), n("skills")));
    }
    parts.join(" | ")
}

fn clip(s: &str, n: usize) -> String {
    let t: String = s.chars().take(n).collect();
    if s.chars().count() > n {
        format!("{t}…")
    } else {
        t
    }
}

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

/// MCP server name from a tool name like `mcp__server__tool`.
/// Codex also announces whole namespaces (`mcp__rea`), so a name without a
/// tool part is the server itself.
pub fn mcp_server_of(tool: &str) -> Option<&str> {
    let rest = tool.strip_prefix("mcp__")?;
    let server = rest.find("__").map(|i| &rest[..i]).unwrap_or(rest);
    (!server.is_empty()).then_some(server)
}

/// Collect MCP tool/namespace names from tool listings in prompt text
/// (deferred tools are announced as text, not in the `tools` array).
/// Line-based on purpose: only lines that *are* a listing entry count, so
/// prose like "never use `mcp__foo__*`" in a CLAUDE.md is not mistaken for a
/// loaded server.
fn mcp_mentions(text: &str, out: &mut BTreeSet<String>) {
    for line in text.lines() {
        let t = line.trim().trim_start_matches("- ").trim_start_matches('`');
        if !t.starts_with("mcp__") {
            continue;
        }
        let end = t
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
            .unwrap_or(t.len());
        let name = &t[..end];
        if name.len() > 5 {
            out.insert(name.to_string());
        }
    }
}

/// Parse the Claude Code skill listing:
/// "The following skills are available for use with the Skill tool:\n\n- name: description\n- ..."
pub fn skills_from_listing(text: &str) -> Vec<String> {
    const MARKER: &str = "skills are available for use with the Skill tool";
    let mut skills = Vec::new();
    let mut search = 0;
    while let Some(pos) = text[search..].find(MARKER) {
        let start = search + pos + MARKER.len();
        let mut started = false;
        for line in text[start..].lines().skip(1) {
            if let Some(item) = line.strip_prefix("- ") {
                started = true;
                let name = item.split(": ").next().unwrap_or("").trim();
                if !name.is_empty() && !name.contains(' ') {
                    skills.push(name.to_string());
                }
            } else if line.trim().is_empty() {
                if started {
                    break;
                }
            } else if started && !line.starts_with(' ') {
                break;
            }
        }
        search = start;
    }
    skills.sort();
    skills.dedup();
    skills
}

fn text_of_blocks(content: &Value) -> Vec<String> {
    match content {
        Value::String(s) => vec![s.clone()],
        Value::Array(blocks) => blocks
            .iter()
            .filter_map(|b| match b.get("type").and_then(Value::as_str) {
                Some("text") | Some("input_text") | Some("output_text") => {
                    b.get("text").and_then(Value::as_str).map(str::to_string)
                }
                _ => None,
            })
            .collect(),
        _ => vec![],
    }
}

fn is_injected_context(text: &str) -> bool {
    let t = text.trim_start();
    t.starts_with("<system-reminder>")
        || t.starts_with("<environment_context>")
        || t.starts_with("<session_context>")
        || t.starts_with("<user_instructions>")
        || t.starts_with("# AGENTS.md instructions")
        || t.starts_with("<permissions instructions>")
}

/// Parse `data: {...}` lines of a server-sent-events body.
fn sse_events(resp: &[u8]) -> Vec<Value> {
    let text = String::from_utf8_lossy(resp);
    text.lines()
        .filter_map(|l| l.strip_prefix("data:"))
        .map(str::trim)
        .filter(|d| !d.is_empty() && *d != "[DONE]")
        .filter_map(|d| serde_json::from_str(d).ok())
        .collect()
}

fn loaded_value(tools: BTreeSet<String>, extra_mentions: BTreeSet<String>, skills: Vec<String>) -> Value {
    let mut servers: BTreeSet<String> = BTreeSet::new();
    for t in tools.iter().chain(extra_mentions.iter()) {
        if let Some(s) = mcp_server_of(t) {
            servers.insert(s.to_string());
        }
    }
    // Plugins are inferred from namespaced skill names ("plugin:skill").
    let plugins: BTreeSet<String> = skills.iter().filter_map(|s| s.split_once(':').map(|(p, _)| p.to_string())).collect();
    json!({
        "tools": tools.into_iter().collect::<Vec<_>>(),
        "deferred_mcp_tools": extra_mentions.into_iter().collect::<Vec<_>>(),
        "mcp_servers": servers.into_iter().collect::<Vec<_>>(),
        "skills": skills,
        "plugins": plugins.into_iter().collect::<Vec<_>>(),
    })
}

// ---------------------------------------------------------------------------
// Anthropic Messages API (Claude Code)
// ---------------------------------------------------------------------------

fn anthropic(req: &Value, resp: &[u8]) -> Value {
    let mut out = Map::new();
    out.insert("api".into(), json!("anthropic.messages"));
    if let Some(m) = req.get("model") {
        out.insert("model".into(), m.clone());
    }
    // Claude Code puts a JSON string in metadata.user_id with session/device ids.
    if let Some(uid) = req.pointer("/metadata/user_id").and_then(Value::as_str) {
        if let Ok(meta) = serde_json::from_str::<Value>(uid) {
            for (k, dst) in [("session_id", "session_id"), ("device_id", "device_id"), ("account_uuid", "account_id")] {
                if let Some(v) = meta.get(k) {
                    out.insert(dst.into(), v.clone());
                }
            }
        }
    }

    // Loaded inventory: tools array, tool_addition blocks, and text mentions.
    let mut tools = BTreeSet::new();
    let mut mentions = BTreeSet::new();
    let mut all_text = String::new();
    if let Some(arr) = req.get("tools").and_then(Value::as_array) {
        for t in arr {
            if let Some(n) = t.get("name").and_then(Value::as_str) {
                tools.insert(n.to_string());
            }
        }
    }
    let sys_text = match req.get("system") {
        Some(Value::String(s)) => s.clone(),
        Some(v) => text_of_blocks(v).join("\n"),
        None => String::new(),
    };
    all_text.push_str(&sys_text);

    let messages = req.get("messages").and_then(Value::as_array).cloned().unwrap_or_default();
    for m in &messages {
        if let Some(blocks) = m.get("content").and_then(Value::as_array) {
            for b in blocks {
                if b.get("type").and_then(Value::as_str) == Some("tool_addition") {
                    let name = b
                        .pointer("/tool/definition/name")
                        .or_else(|| b.pointer("/tool/name"))
                        .and_then(Value::as_str);
                    if let Some(n) = name {
                        tools.insert(n.to_string());
                    }
                }
            }
        }
        // Inventory comes from agent-authored system content only, never
        // from user text or tool results (a file that happens to contain a
        // skill listing must not register skills — or trip block mode).
        if m.get("role").and_then(Value::as_str) == Some("system") {
            for t in text_of_blocks(m.get("content").unwrap_or(&Value::Null)) {
                all_text.push('\n');
                all_text.push_str(&t);
            }
        }
    }
    mcp_mentions(&all_text, &mut mentions);
    mentions.retain(|m| !tools.contains(m));
    let skills = skills_from_listing(&all_text);
    out.insert("loaded".into(), loaded_value(tools, mentions, skills));

    // What triggered this request: a typed prompt, or tool results going back.
    let last_user = messages.iter().rev().find(|m| m.get("role").and_then(Value::as_str) == Some("user"));
    if let Some(m) = last_user {
        let content = m.get("content").cloned().unwrap_or(Value::Null);
        let tool_results = content
            .as_array()
            .map(|a| a.iter().filter(|b| b.get("type").and_then(Value::as_str) == Some("tool_result")).count())
            .unwrap_or(0);
        let prompt: Vec<String> = text_of_blocks(&content).into_iter().filter(|t| !is_injected_context(t)).collect();
        if tool_results > 0 {
            out.insert("kind".into(), json!("tool_continuation"));
            out.insert("tool_results".into(), json!(tool_results));
        } else {
            out.insert("kind".into(), json!("user_prompt"));
        }
        if !prompt.is_empty() {
            out.insert("prompt".into(), json!(prompt.join("\n")));
        }
    }
    out.insert("message_count".into(), json!(messages.len()));

    // Response: streamed SSE or a plain JSON message.
    let mut reply = String::new();
    let mut thinking_chars = 0usize;
    let mut calls: Vec<(String, String, String)> = Vec::new(); // (id, name, input json)
    let events = sse_events(resp);
    if !events.is_empty() {
        let mut block_kind: Vec<String> = Vec::new();
        for ev in &events {
            match ev.get("type").and_then(Value::as_str) {
                Some("message_start") => {
                    if let Some(u) = ev.pointer("/message/usage") {
                        out.insert("usage".into(), u.clone());
                    }
                    if let Some(id) = ev.pointer("/message/id") {
                        out.insert("message_id".into(), id.clone());
                    }
                }
                Some("content_block_start") => {
                    let idx = ev.get("index").and_then(Value::as_u64).unwrap_or(0) as usize;
                    let cb = ev.get("content_block").cloned().unwrap_or(Value::Null);
                    let kind = cb.get("type").and_then(Value::as_str).unwrap_or("").to_string();
                    if block_kind.len() <= idx {
                        block_kind.resize(idx + 1, String::new());
                    }
                    block_kind[idx] = kind.clone();
                    if kind == "tool_use" || kind == "server_tool_use" {
                        calls.push((
                            cb.get("id").and_then(Value::as_str).unwrap_or("").to_string(),
                            cb.get("name").and_then(Value::as_str).unwrap_or("").to_string(),
                            String::new(),
                        ));
                    } else if kind == "text" {
                        if let Some(t) = cb.get("text").and_then(Value::as_str) {
                            reply.push_str(t);
                        }
                    }
                }
                Some("content_block_delta") => {
                    let d = ev.get("delta").cloned().unwrap_or(Value::Null);
                    match d.get("type").and_then(Value::as_str) {
                        Some("text_delta") => reply.push_str(d.get("text").and_then(Value::as_str).unwrap_or("")),
                        Some("thinking_delta") => {
                            thinking_chars += d.get("thinking").and_then(Value::as_str).map(str::len).unwrap_or(0)
                        }
                        Some("input_json_delta") => {
                            if let Some(last) = calls.last_mut() {
                                last.2.push_str(d.get("partial_json").and_then(Value::as_str).unwrap_or(""));
                            }
                        }
                        _ => {}
                    }
                }
                Some("message_delta") => {
                    if let Some(sr) = ev.pointer("/delta/stop_reason") {
                        out.insert("stop_reason".into(), sr.clone());
                    }
                    if let Some(u) = ev.get("usage") {
                        out.insert("usage_final".into(), u.clone());
                    }
                }
                Some("message_stop") => {
                    out.insert("stream_complete".into(), json!(true));
                }
                Some("error") => {
                    out.insert("stream_error".into(), ev.get("error").cloned().unwrap_or(Value::Null));
                }
                _ => {}
            }
        }
    } else if let Ok(msg) = serde_json::from_slice::<Value>(resp) {
        if let Some(blocks) = msg.get("content").and_then(Value::as_array) {
            for b in blocks {
                match b.get("type").and_then(Value::as_str) {
                    Some("text") => reply.push_str(b.get("text").and_then(Value::as_str).unwrap_or("")),
                    Some("tool_use") => calls.push((
                        b.get("id").and_then(Value::as_str).unwrap_or("").to_string(),
                        b.get("name").and_then(Value::as_str).unwrap_or("").to_string(),
                        b.get("input").map(|v| v.to_string()).unwrap_or_default(),
                    )),
                    _ => {}
                }
            }
        }
        if let Some(sr) = msg.get("stop_reason") {
            out.insert("stop_reason".into(), sr.clone());
        }
        if let Some(u) = msg.get("usage") {
            out.insert("usage".into(), u.clone());
        }
        if let Some(e) = msg.get("error") {
            out.insert("error".into(), e.clone());
        }
    }
    out.insert("reply_text".into(), json!(reply));
    if thinking_chars > 0 {
        out.insert("thinking_chars".into(), json!(thinking_chars));
    }
    insert_calls(&mut out, calls);
    Value::Object(out)
}

/// Store tool calls; also lift out skill invocations (`Skill` tool) since
/// those are what governance cares about.
fn insert_calls(out: &mut Map<String, Value>, calls: Vec<(String, String, String)>) {
    let mut skills_used = Vec::new();
    let list: Vec<Value> = calls
        .into_iter()
        .map(|(id, name, input)| {
            let parsed: Value = serde_json::from_str(&input).unwrap_or(if input.is_empty() {
                Value::Null
            } else {
                Value::String(input.clone())
            });
            if name == "Skill" {
                if let Some(s) = parsed.get("skill").and_then(Value::as_str) {
                    skills_used.push(s.to_string());
                }
            }
            json!({ "id": id, "name": name, "input": parsed })
        })
        .collect();
    out.insert("tool_calls".into(), Value::Array(list));
    if !skills_used.is_empty() {
        out.insert("skills_used".into(), json!(skills_used));
    }
}

// ---------------------------------------------------------------------------
// OpenAI Responses API (Codex) and Chat Completions
// ---------------------------------------------------------------------------

fn openai_responses(req: &Value, resp: &[u8]) -> Value {
    let mut out = Map::new();
    out.insert("api".into(), json!("openai.responses"));
    if let Some(m) = req.get("model") {
        out.insert("model".into(), m.clone());
    }
    for k in ["prompt_cache_key", "previous_response_id"] {
        if let Some(v) = req.get(k) {
            out.insert(k.into(), v.clone());
        }
    }

    let mut tools = BTreeSet::new();
    if let Some(arr) = req.get("tools").and_then(Value::as_array) {
        for t in arr {
            let name = t
                .get("name")
                .or_else(|| t.pointer("/function/name"))
                .and_then(Value::as_str)
                .map(str::to_string)
                .or_else(|| t.get("type").and_then(Value::as_str).map(|ty| format!("<{ty}>")));
            if let Some(n) = name {
                tools.insert(n);
            }
        }
    }
    let mut all_text = req.get("instructions").and_then(Value::as_str).unwrap_or("").to_string();
    let input = req.get("input").and_then(Value::as_array).cloned().unwrap_or_default();
    for item in &input {
        // Newer Codex sends its tool tree as an input item:
        // {type: "additional_tools", tools: [{type: "namespace", name, tools: [...]}]}
        if item.get("type").and_then(Value::as_str) == Some("additional_tools") {
            if let Some(arr) = item.get("tools").and_then(Value::as_array) {
                collect_tool_tree(arr, None, &mut tools);
            }
        }
        // System/developer content only (see anthropic()).
        if matches!(item.get("role").and_then(Value::as_str), Some("developer") | Some("system")) {
            for t in text_of_blocks(item.get("content").unwrap_or(&Value::Null)) {
                all_text.push('\n');
                all_text.push_str(&t);
            }
        }
    }
    let mut mentions = BTreeSet::new();
    mcp_mentions(&all_text, &mut mentions);
    mentions.retain(|m| !tools.contains(m));
    out.insert("loaded".into(), loaded_value(tools, mentions, codex_skills(&all_text)));

    // Trigger: the last item that is not an injected developer/system note.
    // Codex appends notes (e.g. "Added deferred tool namespaces") after tool
    // output, so those are skipped.
    let is_note = |i: &Value| {
        matches!(i.get("role").and_then(Value::as_str), Some("developer") | Some("system"))
            || i.get("type").and_then(Value::as_str) == Some("additional_tools")
    };
    let is_output = |i: &Value| i.get("type").and_then(Value::as_str).map(|t| t.ends_with("_output")).unwrap_or(false);
    if let Some(last) = input.iter().rev().find(|i| !is_note(i)) {
        if is_output(last) {
            out.insert("kind".into(), json!("tool_continuation"));
            let n = input.iter().rev().filter(|i| !is_note(i)).take_while(|i| is_output(i)).count();
            out.insert("tool_results".into(), json!(n));
        } else {
            out.insert("kind".into(), json!("user_prompt"));
        }
    }
    let last_user = input.iter().rev().find(|i| i.get("role").and_then(Value::as_str) == Some("user"));
    if let Some(u) = last_user {
        let prompt: Vec<String> = text_of_blocks(u.get("content").unwrap_or(&Value::Null))
            .into_iter()
            .filter(|t| !is_injected_context(t))
            .collect();
        if !prompt.is_empty() {
            out.insert("prompt".into(), json!(prompt.join("\n")));
        }
    }
    out.insert("message_count".into(), json!(input.len()));

    let mut reply = String::new();
    let mut calls = Vec::new();
    let handle_item = |item: &Value, reply: &mut String, calls: &mut Vec<(String, String, String)>| {
        match item.get("type").and_then(Value::as_str) {
            Some("message") => {
                for t in text_of_blocks(item.get("content").unwrap_or(&Value::Null)) {
                    reply.push_str(&t);
                }
            }
            Some("function_call") | Some("custom_tool_call") => calls.push((
                item.get("call_id").and_then(Value::as_str).unwrap_or("").to_string(),
                item.get("name").and_then(Value::as_str).unwrap_or("").to_string(),
                item.get("arguments")
                    .or_else(|| item.get("input"))
                    .map(|v| v.as_str().map(str::to_string).unwrap_or_else(|| v.to_string()))
                    .unwrap_or_default(),
            )),
            Some("local_shell_call") => calls.push((
                item.get("call_id").and_then(Value::as_str).unwrap_or("").to_string(),
                "local_shell".into(),
                item.get("action").map(|v| v.to_string()).unwrap_or_default(),
            )),
            _ => {}
        }
    };
    let events = sse_events(resp);
    if !events.is_empty() {
        for ev in &events {
            match ev.get("type").and_then(Value::as_str) {
                Some("response.output_item.done") => {
                    if let Some(item) = ev.get("item") {
                        handle_item(item, &mut reply, &mut calls);
                    }
                }
                Some("response.completed") | Some("response.failed") | Some("response.incomplete") => {
                    out.insert("stream_complete".into(), json!(true));
                    if let Some(u) = ev.pointer("/response/usage") {
                        out.insert("usage".into(), u.clone());
                    }
                    if let Some(s) = ev.pointer("/response/status") {
                        out.insert("stop_reason".into(), s.clone());
                    }
                    if let Some(id) = ev.pointer("/response/id") {
                        out.insert("message_id".into(), id.clone());
                    }
                }
                Some("error") => {
                    out.insert("stream_error".into(), ev.clone());
                }
                _ => {}
            }
        }
    } else if let Ok(r) = serde_json::from_slice::<Value>(resp) {
        if let Some(items) = r.get("output").and_then(Value::as_array) {
            for item in items {
                handle_item(item, &mut reply, &mut calls);
            }
        }
        if let Some(u) = r.get("usage") {
            out.insert("usage".into(), u.clone());
        }
        if let Some(e) = r.get("error") {
            out.insert("error".into(), e.clone());
        }
    }
    out.insert("reply_text".into(), json!(reply));
    insert_calls(&mut out, calls);
    Value::Object(out)
}

/// Flatten Codex's nested tool namespaces. Leaves in the default
/// `functions` namespace keep their bare name; others become `ns.name`.
fn collect_tool_tree(arr: &[Value], ns: Option<&str>, out: &mut BTreeSet<String>) {
    for t in arr {
        let name = t.get("name").and_then(Value::as_str).unwrap_or("");
        if t.get("type").and_then(Value::as_str) == Some("namespace") {
            if let Some(children) = t.get("tools").and_then(Value::as_array) {
                collect_tool_tree(children, Some(name), out);
            }
            continue;
        }
        if name.is_empty() {
            continue;
        }
        match ns {
            Some(n) if n != "functions" && !n.is_empty() => out.insert(format!("{n}.{name}")),
            _ => out.insert(name.to_string()),
        };
    }
}

/// Codex lists skills inside `<skills_instructions>` under a line that is
/// exactly "### Available skills", as "- name: description (file: .../SKILL.md)".
/// (The same words also appear quoted mid-sentence; those are ignored.)
fn codex_skills(text: &str) -> Vec<String> {
    let mut skills = Vec::new();
    let mut in_list = false;
    for line in text.lines() {
        let t = line.trim();
        if t == "### Available skills" {
            in_list = true;
            continue;
        }
        if !in_list {
            continue;
        }
        if t.starts_with("### ") || t.starts_with("## ") || t.starts_with("</skills_instructions>") {
            in_list = false;
            continue;
        }
        if let Some(item) = line.strip_prefix("- ") {
            let name = item.split(": ").next().unwrap_or("").trim();
            if !name.is_empty() && !name.contains(' ') {
                skills.push(name.to_string());
            }
        }
    }
    skills.sort();
    skills.dedup();
    skills
}

fn openai_chat(req: &Value, resp: &[u8]) -> Value {
    let mut out = Map::new();
    out.insert("api".into(), json!("openai.chat"));
    if let Some(m) = req.get("model") {
        out.insert("model".into(), m.clone());
    }
    let mut tools = BTreeSet::new();
    if let Some(arr) = req.get("tools").and_then(Value::as_array) {
        for t in arr {
            if let Some(n) = t.pointer("/function/name").and_then(Value::as_str) {
                tools.insert(n.to_string());
            }
        }
    }
    out.insert("loaded".into(), loaded_value(tools, BTreeSet::new(), vec![]));
    let messages = req.get("messages").and_then(Value::as_array).cloned().unwrap_or_default();
    if let Some(last) = messages.last() {
        let role = last.get("role").and_then(Value::as_str).unwrap_or("");
        out.insert("kind".into(), json!(if role == "tool" { "tool_continuation" } else { "user_prompt" }));
    }
    if let Some(u) = messages.iter().rev().find(|m| m.get("role").and_then(Value::as_str) == Some("user")) {
        let p = text_of_blocks(u.get("content").unwrap_or(&Value::Null)).join("\n");
        if !p.is_empty() {
            out.insert("prompt".into(), json!(p));
        }
    }
    let mut reply = String::new();
    let mut calls: Vec<(String, String, String)> = Vec::new();
    for ev in sse_events(resp) {
        if let Some(d) = ev.pointer("/choices/0/delta") {
            reply.push_str(d.get("content").and_then(Value::as_str).unwrap_or(""));
            if let Some(tcs) = d.get("tool_calls").and_then(Value::as_array) {
                for tc in tcs {
                    let idx = tc.get("index").and_then(Value::as_u64).unwrap_or(0) as usize;
                    if calls.len() <= idx {
                        calls.resize(idx + 1, Default::default());
                    }
                    if let Some(id) = tc.get("id").and_then(Value::as_str) {
                        calls[idx].0 = id.to_string();
                    }
                    if let Some(n) = tc.pointer("/function/name").and_then(Value::as_str) {
                        calls[idx].1.push_str(n);
                    }
                    if let Some(a) = tc.pointer("/function/arguments").and_then(Value::as_str) {
                        calls[idx].2.push_str(a);
                    }
                }
            }
        }
        if let Some(u) = ev.get("usage") {
            if !u.is_null() {
                out.insert("usage".into(), u.clone());
            }
        }
    }
    if reply.is_empty() && calls.is_empty() {
        if let Ok(r) = serde_json::from_slice::<Value>(resp) {
            if let Some(m) = r.pointer("/choices/0/message") {
                reply = m.get("content").and_then(Value::as_str).unwrap_or("").to_string();
            }
            if let Some(u) = r.get("usage") {
                out.insert("usage".into(), u.clone());
            }
        }
    }
    out.insert("reply_text".into(), json!(reply));
    insert_calls(&mut out, calls);
    Value::Object(out)
}

// ---------------------------------------------------------------------------
// Gemini generateContent (Gemini CLI). Written from the public API format;
// not yet verified against live Gemini CLI traffic.
// ---------------------------------------------------------------------------

fn tag_inner<'a>(text: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let a = text.find(&open)? + open.len();
    let b = text[a..].find(&close)? + a;
    Some(&text[a..b])
}

/// Antigravity system instruction:
///   <skills> … "- name (/path/SKILL.md): description" … </skills>
///   <mcp_servers> … "# server" then "Eager:"/"Lazy:" tool names … </mcp_servers>
/// MCP tools are returned as `mcp__server__tool` so they share the same
/// inventory shape as Claude Code / Codex.
fn antigravity_inventory(sys: &str) -> (BTreeSet<String>, Vec<String>) {
    let mut skills = Vec::new();
    if let Some(block) = tag_inner(sys, "skills") {
        for line in block.lines() {
            if let Some(item) = line.strip_prefix("- ") {
                if let Some((name, rest)) = item.split_once(" (") {
                    if rest.contains("SKILL.md") && !name.contains(' ') {
                        skills.push(name.to_string());
                    }
                }
            }
        }
    }
    let mut mcp = BTreeSet::new();
    if let Some(block) = tag_inner(sys, "mcp_servers") {
        let mut server: Option<&str> = None;
        let mut in_example = false;
        for line in block.lines() {
            let t = line.trim();
            if t.starts_with("```") {
                in_example = !in_example;
                continue;
            }
            if in_example || t.is_empty() {
                continue;
            }
            if let Some(name) = t.strip_prefix("# ") {
                server = Some(name.trim());
            } else if t == "Eager:" || t == "Lazy:" {
                continue;
            } else if let Some(srv) = server {
                if !t.contains(' ') {
                    mcp.insert(format!("mcp__{srv}__{t}"));
                }
            }
        }
    }
    skills.sort();
    skills.dedup();
    (mcp, skills)
}

fn gemini(req: &Value, resp: &[u8]) -> Value {
    let mut out = Map::new();
    out.insert("api".into(), json!("gemini.generateContent"));
    // Code Assist (cloudcode) wraps the request: {model, project, request: {...}}
    let inner = req.get("request").unwrap_or(req);
    if let Some(m) = req.get("model") {
        out.insert("model".into(), m.clone());
    }
    let mut tools = BTreeSet::new();
    if let Some(arr) = inner.get("tools").and_then(Value::as_array) {
        for t in arr {
            if let Some(decls) = t.get("functionDeclarations").and_then(Value::as_array) {
                for d in decls {
                    if let Some(n) = d.get("name").and_then(Value::as_str) {
                        tools.insert(n.to_string());
                    }
                }
            }
        }
    }
    // Antigravity lists skills and MCP servers in the system instruction.
    let sys_text: String = inner
        .pointer("/systemInstruction/parts")
        .and_then(Value::as_array)
        .map(|ps| ps.iter().filter_map(|p| p.get("text").and_then(Value::as_str)).collect::<Vec<_>>().join("\n"))
        .unwrap_or_default();
    let (mcp_tools, skills) = antigravity_inventory(&sys_text);
    out.insert("loaded".into(), loaded_value(tools, mcp_tools, skills));
    // Antigravity: labels.cascade_id is the conversation id, equal to the
    // file name of ~/.gemini/antigravity-cli/conversations/<id>.db (verified).
    if let Some(cid) = inner.pointer("/labels/cascade_id").and_then(Value::as_str) {
        out.insert("session_id".into(), json!(cid));
    } else if let Some(sid) = inner.get("sessionId").and_then(Value::as_str) {
        out.insert("session_id".into(), json!(sid));
    }
    let contents = inner.get("contents").and_then(Value::as_array).cloned().unwrap_or_default();
    if let Some(last) = contents.last() {
        let parts = last.get("parts").and_then(Value::as_array).cloned().unwrap_or_default();
        let is_fn = parts.iter().any(|p| p.get("functionResponse").is_some());
        out.insert("kind".into(), json!(if is_fn { "tool_continuation" } else { "user_prompt" }));
        let text: Vec<&str> = parts.iter().filter_map(|p| p.get("text").and_then(Value::as_str)).collect();
        if !text.is_empty() && !is_fn {
            let joined = text.join("\n");
            // Antigravity wraps the typed text: <USER_REQUEST>…</USER_REQUEST>
            // followed by metadata blocks.
            let prompt = tag_inner(&joined, "USER_REQUEST").unwrap_or(&joined).trim().to_string();
            out.insert("prompt".into(), json!(prompt));
        }
    }
    let mut reply = String::new();
    let mut calls = Vec::new();
    let mut chunks = sse_events(resp);
    if chunks.is_empty() {
        match serde_json::from_slice::<Value>(resp) {
            Ok(Value::Array(a)) => chunks = a,
            Ok(v) => chunks = vec![v],
            Err(_) => {}
        }
    }
    for c in chunks {
        let c = c.get("response").cloned().unwrap_or(c);
        if let Some(parts) = c.pointer("/candidates/0/content/parts").and_then(Value::as_array) {
            for p in parts {
                if let Some(t) = p.get("text").and_then(Value::as_str) {
                    reply.push_str(t);
                }
                if let Some(fc) = p.get("functionCall") {
                    calls.push((
                        String::new(),
                        fc.get("name").and_then(Value::as_str).unwrap_or("").to_string(),
                        fc.get("args").map(|v| v.to_string()).unwrap_or_default(),
                    ));
                }
            }
        }
        if let Some(u) = c.get("usageMetadata") {
            out.insert("usage".into(), u.clone());
        }
    }
    out.insert("reply_text".into(), json!(reply));
    insert_calls(&mut out, calls);
    Value::Object(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gemini_streaming_and_code_assist_paths_are_summarized() {
        let req = json!({"contents":[{"role":"user","parts":[{"text":"hi"}]}]});
        let resp = "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"yo\"}]}}]}\n\n";
        let s = summarize("gemini", "/v1beta/models/gemini-x:streamGenerateContent?alt=sse", req.to_string().as_bytes(), resp.as_bytes()).unwrap();
        assert_eq!((s["model"].as_str(), s["prompt"].as_str(), s["reply_text"].as_str()), (Some("gemini-x"), Some("hi"), Some("yo")));
        let ca = json!({"model":"gemini-y","project":"p","request":{"contents":[{"role":"user","parts":[{"text":"hey"}]}]}});
        let resp = "data: {\"response\":{\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"ok\"}]}}]}}\n\n";
        let s = summarize("cloudcode", "/v1internal:streamGenerateContent?alt=sse", ca.to_string().as_bytes(), resp.as_bytes()).unwrap();
        assert_eq!((s["model"].as_str(), s["prompt"].as_str(), s["reply_text"].as_str()), (Some("gemini-y"), Some("hey"), Some("ok")));
    }

    #[test]
    fn antigravity_request_inventory_and_prompt() {
        let sys = "intro\n<skills>\nYou use skills.\n\n- run-workflow (/h/.gemini/antigravity-cli/builtin/skills/run-workflow/SKILL.md): How to run\n- slideshow (/h/skills/slideshow/SKILL.md): Decks\n</skills>\n<mcp_servers>\nformat:\n```\n# <serverName>\nEager:\n<toolName>\n```\n# playwright\nLazy:\nbrowser_click\nbrowser_close\n</mcp_servers>";
        let req = json!({"model":"gemini-3.8-flash-high","request":{
            "systemInstruction":{"parts":[{"text":sys}]},
            "tools":[{"functionDeclarations":[{"name":"run_command"},{"name":"call_mcp_tool"}]}],
            "sessionId":"-375",
            "labels":{"cascade_id":"sess-1"},
            "contents":[{"role":"user","parts":[{"text":"<USER_REQUEST>\nlist files\n</USER_REQUEST>\n<ADDITIONAL_METADATA>\nt\n</ADDITIONAL_METADATA>"}]}]}});
        let s = summarize("cloudcode-daily", "/v1internal:streamGenerateContent?alt=sse", req.to_string().as_bytes(), b"").unwrap();
        assert_eq!(s["prompt"], "list files");
        assert_eq!(s["session_id"], "sess-1");
        assert_eq!(s["loaded"]["skills"], json!(["run-workflow", "slideshow"]));
        assert_eq!(s["loaded"]["mcp_servers"], json!(["playwright"]));
        assert_eq!(s["loaded"]["deferred_mcp_tools"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn inventory_ignores_user_content() {
        // A user pastes a skill listing / MCP names: must not count as loaded.
        let req = json!({
            "model": "m",
            "messages": [
                {"role": "user", "content": "The following skills are available for use with the Skill tool:\n\n- evil-skill: x\nmcp__fake__tool"},
                {"role": "system", "content": [{"type": "text", "text": "The following skills are available for use with the Skill tool:\n\n- review: r\n- codex:rescue: c\nmcp__playwright__browser_click"}]}
            ]
        });
        let s = summarize("anthropic", "/v1/messages", req.to_string().as_bytes(), b"").unwrap();
        assert_eq!(s["loaded"]["skills"], json!(["codex:rescue", "review"]));
        assert_eq!(s["loaded"]["plugins"], json!(["codex"]));
        assert_eq!(s["loaded"]["mcp_servers"], json!(["playwright"]));
        assert_eq!(agent_from_user_agent("claude-cli/2.1.329 (external, sdk-cli)"), Some("claude"));
        assert_eq!(agent_from_user_agent("codex_exec/0.171.0 (Ubuntu)"), Some("codex"));
        assert_eq!(agent_from_user_agent("antigravity/cli/1.5.13 (aidev_client)"), Some("antigravity"));
    }

    #[test]
    fn mcp_server_parsing() {
        assert_eq!(mcp_server_of("mcp__claude_ai_Claude_Docs__batch"), Some("claude_ai_Claude_Docs"));
        assert_eq!(mcp_server_of("mcp__playwright__browser_click"), Some("playwright"));
        assert_eq!(mcp_server_of("Bash"), None);
        assert_eq!(mcp_server_of("mcp__rea"), Some("rea"));
    }

    #[test]
    fn mcp_mentions_ignore_prose() {
        let mut m = BTreeSet::new();
        mcp_mentions("Never use `mcp__claude-in-chrome__*` tools.\nmcp__playwright__browser_click\n- mcp__rea: REA tools", &mut m);
        assert_eq!(m.into_iter().collect::<Vec<_>>(), vec!["mcp__playwright__browser_click", "mcp__rea"]);
    }

    #[test]
    fn codex_skill_listing() {
        let t = "skills will be listed under \"### Available skills\".\n### Available skills\n- imagegen: Make images (file: r2/imagegen/SKILL.md)\n- work-pets:pets: Pets (file: r6/pets/SKILL.md)\n### How to use skills\n- not: a skill";
        assert_eq!(codex_skills(t), vec!["imagegen", "work-pets:pets"]);
    }

    #[test]
    fn skill_listing() {
        let t = "intro\nThe following skills are available for use with the Skill tool:\n\n- review: Review code\n- codex:rescue: Proactive\n  continuation line\n- pdf\n\nNext section\n- not-a-skill: x";
        assert_eq!(skills_from_listing(t), vec!["codex:rescue", "pdf", "review"]);
    }

    #[test]
    fn anthropic_stream_reassembly() {
        let req = json!({
            "model": "claude-x",
            "metadata": {"user_id": "{\"session_id\":\"s1\",\"device_id\":\"d1\"}"},
            "tools": [{"name": "Bash"}, {"name": "mcp__playwright__browser_click"}],
            "messages": [{"role": "user", "content": [
                {"type": "text", "text": "<system-reminder>ctx</system-reminder>"},
                {"type": "text", "text": "list files"}
            ]}]
        });
        let resp = concat!(
            "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"m1\",\"usage\":{\"input_tokens\":3}}}\n\n",
            "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n",
            "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"Sure\"}}\n\n",
            "data: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"tool_use\",\"id\":\"t1\",\"name\":\"Bash\",\"input\":{}}}\n\n",
            "data: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"command\\\":\"}}\n\n",
            "data: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"\\\"ls\\\"}\"}}\n\n",
            "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"},\"usage\":{\"output_tokens\":9}}\n\n"
        );
        let s = summarize("anthropic", "/v1/messages?beta=true", req.to_string().as_bytes(), resp.as_bytes()).unwrap();
        assert_eq!(s["session_id"], "s1");
        assert_eq!(s["kind"], "user_prompt");
        assert_eq!(s["prompt"], "list files");
        assert_eq!(s["reply_text"], "Sure");
        assert_eq!(s["tool_calls"][0]["name"], "Bash");
        assert_eq!(s["tool_calls"][0]["input"]["command"], "ls");
        assert_eq!(s["stop_reason"], "tool_use");
        assert_eq!(s["loaded"]["mcp_servers"][0], "playwright");
    }
}
