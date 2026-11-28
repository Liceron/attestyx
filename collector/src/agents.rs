//! Registry of supported coding agents and how each one is pointed at the
//! proxy. Routing approaches follow Headroom's (`headroom wrap <agent>`),
//! which has been validated against each tool; the `verified` flag says
//! whether *attestyx* has been tested live with that agent.
//!
//! Three kinds of support:
//! * `Launch`  — `attestyx wrap <agent>` starts the agent with env vars / args.
//!   Nothing on disk is modified.
//! * `Setup`   — the agent is a desktop app/extension configured through a
//!   settings file. `attestyx setup <agent>` prints the change; `--apply` makes it
//!   (with a backup) and `--undo` restores the backup. Needs `attestyx daemon`.
//! * `Manual`  — the agent only takes a base URL in its own settings UI;
//!   `attestyx setup <agent>` prints what to enter. Needs `attestyx daemon`.

use serde_json::json;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Launch,
    Setup,
    Manual,
}

/// How far an agent has been tested with attestyx.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tested {
    /// Real account, real replies, extraction checked.
    Live,
    /// Real agent binary run through attestyx with fake keys: its model
    /// request reached the proxy and the right provider answered (401).
    Routing,
    /// Only side requests (model list, MCP, metadata) were seen; the agent
    /// needs a real login before it sends a model request.
    Partial,
    /// Could not be run here (GUI app, or needs a paid login before any
    /// request is sent).
    No,
}

impl Tested {
    pub fn label(self) -> &'static str {
        match self {
            Tested::Live => "live",
            Tested::Routing => "routing",
            Tested::Partial => "partial",
            Tested::No => "no",
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct AgentInfo {
    pub name: &'static str,
    pub display: &'static str,
    pub kind: Kind,
    pub tested: Tested,
    /// Programs to try, in order (Launch only).
    pub programs: &'static [&'static str],
    pub note: &'static str,
}

pub const AGENTS: &[AgentInfo] = &[
    AgentInfo { name: "claude", display: "Claude Code (CLI)", kind: Kind::Launch, tested: Tested::Live, programs: &["claude"],
        note: "ANTHROPIC_BASE_URL via env and --settings (beats project settings.local.json)" },
    AgentInfo { name: "codex", display: "OpenAI Codex CLI", kind: Kind::Launch, tested: Tested::Live, programs: &["codex"],
        note: "custom model provider via -c; ChatGPT login and API keys" },
    AgentInfo { name: "gemini", display: "Google Gemini CLI", kind: Kind::Launch, tested: Tested::Routing, programs: &["gemini"],
        note: "Google login: CODE_ASSIST_ENDPOINT; API key: GOOGLE_GEMINI_BASE_URL (run `attestyx setup gemini --apply` once). Vertex AI not routed" },
    AgentInfo { name: "antigravity", display: "Google Antigravity CLI (agy)", kind: Kind::Launch, tested: Tested::Live, programs: &["agy"],
        note: "CLOUD_CODE_URL -> daily-cloudcode-pa.googleapis.com (Google login). Antigravity IDE app: not covered" },
    AgentInfo { name: "antigravity-ide", display: "Google Antigravity IDE (desktop app)", kind: Kind::Launch, tested: Tested::Partial,
        programs: &["antigravity", "Antigravity", "/usr/share/antigravity/antigravity", "/opt/Antigravity/antigravity",
                    "/Applications/Antigravity.app/Contents/MacOS/Antigravity"],
        note: "launch with CLOUD_CODE_URL (verified: the IDE's language server receives and honours it); quit the IDE first. Company-wide: `attestyx setup antigravity-ide`. Chat not tested (needs a desktop login)" },
    AgentInfo { name: "opencode", display: "OpenCode", kind: Kind::Launch, tested: Tested::Routing, programs: &["opencode"],
        note: "OPENCODE_CONFIG_CONTENT overrides anthropic/openai provider baseURL" },
    AgentInfo { name: "copilot", display: "GitHub Copilot CLI", kind: Kind::Launch, tested: Tested::Partial, programs: &["copilot"],
        note: "native mode: COPILOT_API_URL (keeps the subscription); ATTESTYX_COPILOT_PLAN=business|enterprise. Tested: /meta + MCP via proxy; chat needs a real GitHub login" },
    AgentInfo { name: "aider", display: "Aider", kind: Kind::Launch, tested: Tested::Routing, programs: &["aider"],
        note: "OPENAI_API_BASE + ANTHROPIC_BASE_URL" },
    AgentInfo { name: "openclaude", display: "OpenClaude", kind: Kind::Launch, tested: Tested::Routing, programs: &["openclaude"],
        note: "OPENAI_API_BASE + ANTHROPIC_BASE_URL" },
    AgentInfo { name: "goose", display: "Goose (Block)", kind: Kind::Launch, tested: Tested::Routing, programs: &["goose"],
        note: "OPENAI_BASE_URL / OPENAI_API_BASE + ANTHROPIC_BASE_URL" },
    AgentInfo { name: "openhands", display: "OpenHands CLI", kind: Kind::Launch, tested: Tested::Routing, programs: &["openhands"],
        note: "LLM_BASE_URL from LLM_MODEL's provider (openai/anthropic/mistral/xai/moonshot) + --override-with-envs; needs LLM_MODEL and LLM_API_KEY" },
    AgentInfo { name: "kimi", display: "Kimi CLI", kind: Kind::Launch, tested: Tested::Routing, programs: &["kimi", "kimi-cli"],
        note: "API-key providers: `attestyx setup kimi --apply` (tested). /login accounts: KIMI_CODE_BASE_URL + region auth host, one /login inside wrap (needs an account to test)" },
    AgentInfo { name: "grok", display: "Grok CLI (xAI)", kind: Kind::Launch, tested: Tested::Partial, programs: &["grok"],
        note: "wrap: GROK_MODELS_BASE_URL covers the model list only. API-key chat: [model.\"<id>\"] base_url + env_key in ~/.grok/config.toml (tested). xAI-login chat goes to cli-chat-proxy.grok.com: NOT routed" },
    AgentInfo { name: "vibe", display: "Mistral Vibe", kind: Kind::Launch, tested: Tested::Routing, programs: &["vibe"],
        note: "VIBE_PROVIDERS -> api.mistral.ai" },
    AgentInfo { name: "vscode-claude", display: "Claude Code VS Code extension", kind: Kind::Setup, tested: Tested::Routing, programs: &[],
        note: "env.ANTHROPIC_BASE_URL in ~/.claude/settings.json (also affects the CLI; route verified with the CLI)" },
    AgentInfo { name: "vscode", display: "GitHub Copilot in VS Code", kind: Kind::Setup, tested: Tested::No, programs: &[],
        note: "proxy: overrideProxyUrl / overrideCapiUrl in VS Code settings.json (edit tested; Copilot itself not). Reader: VS Code chatSessions — verified on real VS Code 1.147 (prompt, reply, tool calls)" },
    AgentInfo { name: "grok-build", display: "Grok Build", kind: Kind::Setup, tested: Tested::No, programs: &[],
        note: "[model.grok-build] base_url in ~/.grok/config.toml. Grok Build needs an xAI login: not testable here" },
    AgentInfo { name: "omp", display: "Oh My Pi (omp)", kind: Kind::Setup, tested: Tested::Routing, programs: &["omp"],
        note: "providers.anthropic.baseUrl in ~/.omp/agent/models.yml (env var alone does not work)" },
    AgentInfo { name: "cursor", display: "Cursor", kind: Kind::Manual, tested: Tested::No, programs: &[],
        note: "proxy only with your own API key. Reader: Cursor's state.vscdb cursorDiskKV (location+schema verified on real Cursor 3.31; message rows need a logged-in chat to verify)" },
    AgentInfo { name: "cline", display: "Cline (VS Code)", kind: Kind::Manual, tested: Tested::Routing, programs: &[],
        note: "provider base URL in Cline settings; must end in /v1 (verified with the Cline CLI)" },
    AgentInfo { name: "continue", display: "Continue (VS Code / JetBrains)", kind: Kind::Manual, tested: Tested::Routing, programs: &[],
        note: "per-model apiBase in .continue/config (verified with the Continue CLI `cn`)" },
    AgentInfo { name: "zcode", display: "ZCode (Z.ai desktop)", kind: Kind::Manual, tested: Tested::No, programs: &[],
        note: "provider baseURL in ZCode settings; Z.ai Anthropic endpoint routed via /zai" },
    AgentInfo { name: "openclaw", display: "OpenClaw", kind: Kind::Manual, tested: Tested::Routing, programs: &[],
        note: "openclaw config set models.providers.<p>.baseUrl + .api (verified for anthropic)" },
];

pub fn find(name: &str) -> Option<&'static AgentInfo> {
    let name = match name {
        "claude-code" => "claude",
        "kimi-cli" => "kimi",
        "mistral-vibe" => "vibe",
        "copilot-vscode" => "vscode",
        "agy" => "antigravity",
        other => other,
    };
    AGENTS.iter().find(|a| a.name == name)
}

/// How to launch one agent through the proxy.
#[derive(Debug, Clone, PartialEq)]
pub struct Launch {
    pub env: Vec<(&'static str, String)>,
    /// Shown to the developer before launch (routing gaps, required steps).
    pub warnings: Vec<String>,
    /// Env vars to remove from the child (conflicting routing settings).
    pub env_remove: Vec<&'static str>,
    pub pre_args: Vec<String>,
}

/// Inputs that change routing, gathered from the developer's environment.
#[derive(Debug, Clone, Default)]
pub struct Ctx {
    pub codex_chatgpt: bool,
    pub gemini_api_key: bool,
    pub gemini_vertex: bool,
    /// "business" | "enterprise" | anything else = individual.
    pub copilot_plan: String,
    /// Kimi Code region from its marker file: "global" | "mainland-cn" | "".
    pub kimi_region: String,
    /// `security.auth.selectedType` from ~/.gemini/settings.json.
    pub gemini_selected_type: String,
    /// LLM_MODEL and LLM_API_KEY are both set (OpenHands).
    pub openhands_env_complete: bool,
    /// LLM_MODEL (LiteLLM "provider/model"), for OpenHands.
    pub llm_model: String,
}

/// Proxy prefix for a LiteLLM provider name, when attestyx routes it.
fn litellm_prefix(model: &str) -> Option<&'static str> {
    let provider = model.split('/').next().unwrap_or("");
    Some(match provider {
        "openai" => "openai/v1",
        "anthropic" => "anthropic",
        "mistral" => "mistral/v1",
        "xai" => "xai/v1",
        "moonshot" => "moonshot/v1",
        _ => return None,
    })
}

/// Kimi Code account region: from the logged-in managed provider's
/// base_url in config.toml, else Kimi's own region marker file
/// ("mainland-cn" | "global"). Empty when unknown.
pub fn kimi_region(kimi_home: &std::path::Path) -> String {
    if let Ok(text) = std::fs::read_to_string(kimi_home.join("config.toml")) {
        if let Ok(doc) = text.parse::<toml_edit::DocumentMut>() {
            let url = doc
                .get("providers")
                .and_then(|p| p.get("managed:kimi-code"))
                .and_then(|m| m.get("base_url"))
                .and_then(|u| u.as_str())
                .unwrap_or("");
            if url.contains("api.kimi.ai") {
                return "global".into();
            }
            if url.contains("api.kimi.com") {
                return "mainland-cn".into();
            }
        }
    }
    match std::fs::read_to_string(kimi_home.join("region")).map(|s| s.trim().to_string()) {
        Ok(r) if r == "global" || r == "mainland-cn" => r,
        _ => String::new(),
    }
}

impl Ctx {
    pub fn detect(home: &std::path::Path) -> Self {
        let codex_chatgpt = std::fs::read(home.join(".codex/auth.json"))
            .ok()
            .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
            .and_then(|v| v.get("auth_mode").and_then(|m| m.as_str()).map(|m| m.eq_ignore_ascii_case("chatgpt")))
            .unwrap_or(false);
        Self {
            codex_chatgpt,
            gemini_api_key: std::env::var_os("GEMINI_API_KEY").is_some(),
            gemini_vertex: std::env::var("GOOGLE_GENAI_USE_VERTEXAI").map(|v| v == "true").unwrap_or(false),
            copilot_plan: std::env::var("ATTESTYX_COPILOT_PLAN").unwrap_or_default().to_ascii_lowercase(),
            kimi_region: kimi_region(
                &std::env::var_os("KIMI_CODE_HOME")
                    .map(std::path::PathBuf::from)
                    .unwrap_or_else(|| home.join(".kimi-code")),
            ),
            gemini_selected_type: std::fs::read(home.join(".gemini/settings.json"))
                .ok()
                .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
                .and_then(|v| v.pointer("/security/auth/selectedType").and_then(|t| t.as_str()).map(str::to_string))
                .unwrap_or_default(),
            openhands_env_complete: std::env::var_os("LLM_MODEL").is_some() && std::env::var_os("LLM_API_KEY").is_some(),
            llm_model: std::env::var("LLM_MODEL").unwrap_or_default(),
        }
    }
}

/// Launch recipe for `attestyx wrap <agent>`. `base` is `http://127.0.0.1:<port>`.
pub fn launch(name: &str, base: &str, ctx: &Ctx) -> Option<Launch> {
    let none = || Launch { env: vec![], warnings: vec![], env_remove: vec![], pre_args: vec![] };
    let mut l = none();
    match name {
        "claude" => {
            l.env.push(("ANTHROPIC_BASE_URL", base.to_string()));
            // A settings file's `env` (e.g. a project's settings.local.json)
            // overrides the process environment; command-line settings rank
            // above project/user settings. Verified live.
            l.pre_args = vec!["--settings".into(), json!({ "env": { "ANTHROPIC_BASE_URL": base } }).to_string()];
        }
        "codex" => {
            // requires_openai_auth keeps ChatGPT-login users working;
            // websockets off so traffic is HTTP + SSE. Verified live.
            let provider = format!(
                "model_providers.attestyx={{name=\"attestyx\",base_url=\"{base}/codex\",wire_api=\"responses\",requires_openai_auth={},supports_websockets=false}}",
                ctx.codex_chatgpt
            );
            l.pre_args = vec!["-c".into(), provider, "-c".into(), "model_provider=\"attestyx\"".into()];
        }
        "gemini" => {
            // Gemini resolves auth as settings `security.auth.selectedType`,
            // else from env. GOOGLE_GEMINI_BASE_URL makes the env answer
            // "gateway", which the CLI rejects ("Invalid auth method
            // selected") — so it is only set when the developer's settings
            // already pin gemini-api-key (verified live). CODE_ASSIST_ENDPOINT
            // routes "Login with Google" and never changes auth.
            l.env.push(("CODE_ASSIST_ENDPOINT", format!("{base}/cloudcode")));
            if ctx.gemini_vertex {
                l.warnings.push("Gemini via Vertex AI is not routed through attestyx.".into());
            } else if ctx.gemini_selected_type == "gemini-api-key" {
                l.env.push(("GOOGLE_GEMINI_BASE_URL", format!("{base}/gemini")));
            } else if ctx.gemini_api_key && ctx.gemini_selected_type.is_empty() {
                l.warnings.push(
                    "GEMINI_API_KEY is set but Gemini has no saved auth choice, so API-key traffic \
                     cannot be routed without breaking Gemini. Run `attestyx setup gemini --apply` once."
                        .into(),
                );
            }
        }
        "antigravity-ide" => {
            // Same engine as agy: the IDE spawns resources/bin/language_server
            // with {...process.env, ...loginShellEnv}; the language server
            // logs "Overriding CloudCodeServerURL via CLOUD_CODE_URL" and the
            // env beats its --cloud_code_endpoint flag (verified on 2.34).
            l.env.push(("CLOUD_CODE_URL", format!("{base}/cloudcode-daily")));
            l.warnings.push(
                "Antigravity IDE: quit any running Antigravity window first; a second launch hands over to the \
                 running instance and ignores this routing."
                    .into(),
            );
        }
        "antigravity" => {
            // agy honours CLOUD_CODE_URL for all Cloud Code traffic
            // (loadCodeAssist, quota, streamGenerateContent). Its default
            // host is the *daily* endpoint; prod cloudcode-pa answers 429
            // for Antigravity accounts. Verified live.
            l.env.push(("CLOUD_CODE_URL", format!("{base}/cloudcode-daily")));
        }
        "opencode" => {
            let cfg = json!({
                "provider": {
                    "anthropic": { "options": { "baseURL": format!("{base}/anthropic/v1") } },
                    "openai": { "options": { "baseURL": format!("{base}/openai/v1") } }
                }
            });
            l.env.push(("OPENCODE_CONFIG_CONTENT", cfg.to_string()));
        }
        "copilot" => {
            let prefix = match ctx.copilot_plan.as_str() {
                "business" => "copilot-business",
                "enterprise" => "copilot-enterprise",
                _ => "copilot",
            };
            l.env.push(("COPILOT_API_URL", format!("{base}/{prefix}")));
            // BYOK settings would send traffic elsewhere.
            l.env_remove = vec![
                "COPILOT_PROVIDER_TYPE",
                "COPILOT_PROVIDER_BASE_URL",
                "COPILOT_PROVIDER_API_KEY",
                "COPILOT_PROVIDER_BEARER_TOKEN",
                "COPILOT_PROVIDER_WIRE_API",
            ];
        }
        "aider" | "openclaude" => {
            l.env.push(("OPENAI_API_BASE", format!("{base}/openai/v1")));
            l.env.push(("OPENAI_BASE_URL", format!("{base}/openai/v1")));
            l.env.push(("ANTHROPIC_BASE_URL", format!("{base}/anthropic")));
        }
        "goose" => {
            l.env.push(("OPENAI_BASE_URL", format!("{base}/openai/v1")));
            l.env.push(("OPENAI_API_BASE", format!("{base}/openai/v1")));
            l.env.push(("ANTHROPIC_BASE_URL", format!("{base}/anthropic")));
        }
        "openhands" => {
            // OpenHands CLI 1.16 reads LLM_* env vars only with
            // --override-with-envs, which also makes it use LLM_MODEL /
            // LLM_API_KEY. The base URL is chosen from LLM_MODEL's provider
            // (never guessed: a wrong guess would send the key elsewhere).
            match (ctx.openhands_env_complete, litellm_prefix(&ctx.llm_model)) {
                (true, Some(prefix)) => {
                    l.pre_args.push("--override-with-envs".into());
                    l.env.push(("LLM_BASE_URL", format!("{base}/{prefix}")));
                }
                (true, None) => l.warnings.push(format!(
                    "OpenHands: LLM_MODEL provider '{}' is not routed by attestyx; traffic is not monitored.",
                    ctx.llm_model.split('/').next().unwrap_or("")
                )),
                (false, _) => l.warnings.push(
                    "OpenHands only routes through attestyx when LLM_MODEL (provider/model) and LLM_API_KEY \
                     are set; otherwise its traffic is not monitored."
                        .into(),
                ),
            }
            l.env.push(("OPENAI_BASE_URL", format!("{base}/openai/v1")));
            l.env.push(("OPENAI_API_BASE", format!("{base}/openai/v1")));
            l.env.push(("ANTHROPIC_BASE_URL", format!("{base}/anthropic")));
        }
        "kimi" => {
            // Kimi Code: KIMI_CODE_BASE_URL overrides the managed (/login)
            // provider's base URL for model traffic (resolveKimiCodeRuntimeAuth
            // in Kimi Code 2.7). It also selects a separate login slot, so the
            // developer logs in once inside the wrapped session; the OAuth host
            // is pinned to the account's region. Unknown region -> not routed.
            let (prefix, oauth) = match ctx.kimi_region.as_str() {
                "global" => ("kimi-global", "https://auth.kimi.ai"),
                "mainland-cn" => ("kimi", "https://auth.kimi.com"),
                _ => {
                    l.warnings.push(
                        "Kimi Code region unknown (not logged in?). Run `kimi` and /login first; \
                         API-key providers are routed with `attestyx setup kimi --apply`."
                            .into(),
                    );
                    return Some(l);
                }
            };
            l.env.push(("KIMI_CODE_BASE_URL", format!("{base}/{prefix}/v1")));
            l.env.push(("KIMI_CODE_OAUTH_HOST", oauth.into()));
            l.warnings.push("Kimi Code may ask you to /login once inside the wrapped session (its login is tied to the base URL).".into());
        }
        "grok" => {
            l.env.push(("GROK_MODELS_BASE_URL", format!("{base}/xai/v1")));
        }
        "vibe" => {
            let providers = json!([{
                "name": "mistral",
                "api_base": format!("{base}/mistral/v1"),
                "api_key_env_var": "MISTRAL_API_KEY",
                "browser_auth_base_url": "https://console.mistral.ai",
                "browser_auth_api_base_url": "https://console.mistral.ai/api",
                "backend": "mistral"
            }]);
            l.env.push(("VIBE_PROVIDERS", providers.to_string()));
        }
        _ => return None,
    }
    Some(l)
}

/// Text for `Manual` agents (and the header of `Setup` agents).
pub fn manual_instructions(name: &str, base: &str) -> Option<String> {
    Some(match name {
        "cursor" => format!(
            "Cursor → Settings → Models:\n  • OpenAI API Key: your own key, then \"Override OpenAI Base URL\": {base}/openai/v1\n  • Anthropic API Key: your own key (base URL, where offered): {base}/anthropic\n\
             Note: only requests made with your own API key go through attestyx. Requests on Cursor's\n\
             own plan go to Cursor's servers and cannot be seen by any local proxy."
        ),
        "cline" => format!(
            "Cline → Settings → API Provider:\n  • Anthropic: tick \"Use custom base URL\" → {base}/anthropic/v1   (the /v1 is required)\n  • OpenAI Compatible: Base URL → {base}/openai/v1\n\
             Cline CLI: the same value is `baseUrl` under providers.<provider>.settings in ~/.cline/data/settings/providers.json"
        ),
        "continue" => format!(
            "In .continue/config.yaml (or config.json), set apiBase per model:\n  • provider: anthropic → apiBase: {base}/anthropic/v1/\n  • provider: openai    → apiBase: {base}/openai/v1/"
        ),
        "zcode" => format!(
            "ZCode → Settings → Provider (Anthropic kind) base URL: {base}/zai\n  (Z.ai Anthropic endpoint. For an OpenAI-kind provider use {base}/openai/v1.)"
        ),
        "antigravity-ide" => format!(
            "Antigravity IDE reads CLOUD_CODE_URL at start. Either launch it with `attestyx wrap antigravity-ide`,\n\
             or set it for the whole desktop session (then any launch is monitored):\n\
               • Linux:   attestyx setup antigravity-ide --apply   (writes ~/.config/environment.d/attestyx-antigravity.conf; log out and in)\n\
               • macOS:   launchctl setenv CLOUD_CODE_URL {base}/cloudcode-daily   (IT: a LaunchAgent so it survives reboot)\n\
               • Windows: setx CLOUD_CODE_URL {base}/cloudcode-daily\n\
             Then restart Antigravity and keep `attestyx daemon` running."
        ),
        "openclaw" => format!(
            "OpenClaw (Anthropic provider):\n  openclaw config set models.providers.anthropic.baseUrl '\"{base}/anthropic\"' --strict-json\n  openclaw config set models.providers.anthropic.api '\"anthropic-messages\"' --strict-json\n\
             (Without `api`, a custom baseUrl makes OpenClaw speak the OpenAI format.)\n\
             OpenAI provider: baseUrl '\"{base}/openai/v1\"' (not tested)."
        ),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const B: &str = "http://127.0.0.1:8790";

    fn env_of(l: &Launch, k: &str) -> Option<String> {
        l.env.iter().find(|(n, _)| *n == k).map(|(_, v)| v.clone())
    }

    #[test]
    fn every_launch_agent_has_a_recipe_and_every_manual_has_text() {
        for a in AGENTS {
            match a.kind {
                Kind::Launch => {
                    assert!(launch(a.name, B, &Ctx::default()).is_some(), "{}", a.name);
                    assert!(!a.programs.is_empty(), "{}", a.name);
                }
                Kind::Manual => assert!(manual_instructions(a.name, B).is_some(), "{}", a.name),
                Kind::Setup => {}
            }
        }
    }

    #[test]
    fn launch_urls_resolve_to_expected_upstreams() {
        use crate::routes::{resolve, upstream_url, AuthHints};
        let ctx = Ctx {
            gemini_api_key: true,
            gemini_selected_type: "gemini-api-key".into(),
            kimi_region: "global".into(),
            openhands_env_complete: true,
            llm_model: "openai/gpt-4o-mini".into(),
            ..Default::default()
        };
        // (agent, env var, request path the agent appends, expected upstream)
        let cases = [
            ("grok", "GROK_MODELS_BASE_URL", "/chat/completions", "https://api.x.ai/v1/chat/completions"),
            ("kimi", "KIMI_CODE_BASE_URL", "/chat/completions", "https://api.kimi.ai/coding/v1/chat/completions"),
            ("openhands", "LLM_BASE_URL", "/chat/completions", "https://api.openai.com/v1/chat/completions"),
            ("antigravity", "CLOUD_CODE_URL", "/v1internal:streamGenerateContent", "https://daily-cloudcode-pa.googleapis.com/v1internal:streamGenerateContent"),
            ("aider", "OPENAI_API_BASE", "/chat/completions", "https://api.openai.com/v1/chat/completions"),
            ("aider", "ANTHROPIC_BASE_URL", "/v1/messages", "https://api.anthropic.com/v1/messages"),
            ("copilot", "COPILOT_API_URL", "/chat/completions", "https://api.githubcopilot.com/chat/completions"),
            ("gemini", "CODE_ASSIST_ENDPOINT", "/v1internal:streamGenerateContent", "https://cloudcode-pa.googleapis.com/v1internal:streamGenerateContent"),
            ("gemini", "GOOGLE_GEMINI_BASE_URL", "/v1beta/models/g:streamGenerateContent", "https://generativelanguage.googleapis.com/v1beta/models/g:streamGenerateContent"),
        ];
        for (agent, var, suffix, want) in cases {
            let l = launch(agent, B, &ctx).unwrap();
            let url = env_of(&l, var).unwrap_or_else(|| panic!("{agent} {var}"));
            let path = format!("{}{}", url.strip_prefix(B).unwrap(), suffix);
            assert_eq!(upstream_url(&resolve(&path, AuthHints { has_credentials: true, ..Default::default() }).unwrap(), None), want, "{agent} {var}");
        }
    }

    #[test]
    fn gemini_base_url_only_when_settings_pin_api_key() {
        let pinned = Ctx { gemini_api_key: true, gemini_selected_type: "gemini-api-key".into(), ..Default::default() };
        assert!(env_of(&launch("gemini", B, &pinned).unwrap(), "GOOGLE_GEMINI_BASE_URL").is_some());
        let unpinned = Ctx { gemini_api_key: true, ..Default::default() };
        let l = launch("gemini", B, &unpinned).unwrap();
        assert!(env_of(&l, "GOOGLE_GEMINI_BASE_URL").is_none());
        assert!(l.warnings[0].contains("attestyx setup gemini"));
    }

    #[test]
    fn gemini_google_login_does_not_get_gateway_url() {
        let l = launch("gemini", B, &Ctx::default()).unwrap();
        assert!(env_of(&l, "GOOGLE_GEMINI_BASE_URL").is_none());
        assert!(env_of(&l, "CODE_ASSIST_ENDPOINT").is_some());
    }

    #[test]
    fn openhands_unknown_provider_and_kimi_unknown_region_are_not_guessed() {
        let ctx = Ctx { openhands_env_complete: true, llm_model: "groq/llama".into(), ..Default::default() };
        let l = launch("openhands", B, &ctx).unwrap();
        assert!(env_of(&l, "LLM_BASE_URL").is_none() && !l.warnings.is_empty());
        let l = launch("kimi", B, &Ctx::default()).unwrap();
        assert!(env_of(&l, "KIMI_CODE_BASE_URL").is_none() && !l.warnings.is_empty());
    }

    #[test]
    fn kimi_region_from_config_then_marker() {
        let tmp = tempfile::tempdir().unwrap();
        assert_eq!(kimi_region(tmp.path()), "");
        std::fs::write(tmp.path().join("region"), "mainland-cn\n").unwrap();
        assert_eq!(kimi_region(tmp.path()), "mainland-cn");
        std::fs::write(tmp.path().join("config.toml"), "[providers.\"managed:kimi-code\"]\nbase_url = \"https://api.kimi.ai/coding/v1\"\n").unwrap();
        assert_eq!(kimi_region(tmp.path()), "global");
    }

    #[test]
    fn copilot_plan_selects_host_and_clears_byok() {
        let ctx = Ctx { copilot_plan: "business".into(), ..Default::default() };
        let l = launch("copilot", B, &ctx).unwrap();
        assert_eq!(env_of(&l, "COPILOT_API_URL").unwrap(), format!("{B}/copilot-business"));
        assert!(l.env_remove.contains(&"COPILOT_PROVIDER_BASE_URL"));
    }

    #[test]
    fn vibe_providers_is_valid_json() {
        let l = launch("vibe", B, &Ctx::default()).unwrap();
        let v: serde_json::Value = serde_json::from_str(&env_of(&l, "VIBE_PROVIDERS").unwrap()).unwrap();
        assert_eq!(v[0]["api_base"], format!("{B}/mistral/v1"));
    }
}
