//! Fixed upstream table. Upstreams are never taken from request headers, so
//! the proxy cannot be turned into an open relay (SSRF).
//!
//! Agents point their base URL at `http://127.0.0.1:<port>/<prefix>`; the
//! prefix selects the provider and is stripped before forwarding.
//!
//! Requests with no prefix (Claude Code uses the bare base URL; some agents
//! send side requests such as MCP or telemetry to the bare origin) are routed
//! by recognising the client. If the client cannot be recognised the request
//! is refused locally: credentials must never be forwarded to the wrong
//! provider.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Provider {
    Anthropic,
    OpenAi,
    ChatGpt,
    Gemini,
    CloudCode,
    CloudCodeDaily,
    XAi,
    Mistral,
    Kimi,
    KimiGlobal,
    Moonshot,
    MoonshotCn,
    Copilot,
    CopilotBusiness,
    CopilotEnterprise,
    CopilotCompletions,
    ZaiAnthropic,
}

impl Provider {
    pub fn as_str(self) -> &'static str {
        match self {
            Provider::Anthropic => "anthropic",
            Provider::OpenAi => "openai",
            Provider::ChatGpt => "chatgpt",
            Provider::Gemini => "gemini",
            Provider::CloudCode => "cloudcode",
            Provider::CloudCodeDaily => "cloudcode-daily",
            Provider::XAi => "xai",
            Provider::Mistral => "mistral",
            Provider::Kimi => "kimi",
            Provider::KimiGlobal => "kimi-global",
            Provider::Moonshot => "moonshot",
            Provider::MoonshotCn => "moonshot-cn",
            Provider::Copilot => "copilot",
            Provider::CopilotBusiness => "copilot-business",
            Provider::CopilotEnterprise => "copilot-enterprise",
            Provider::CopilotCompletions => "copilot-completions",
            Provider::ZaiAnthropic => "zai",
        }
    }

    /// Upstream base. May include a path (Kimi, Z.ai); the request path is
    /// appended to it.
    pub fn upstream(self) -> &'static str {
        match self {
            Provider::Anthropic => "https://api.anthropic.com",
            Provider::OpenAi => "https://api.openai.com",
            Provider::ChatGpt => "https://chatgpt.com",
            Provider::Gemini => "https://generativelanguage.googleapis.com",
            Provider::CloudCode => "https://cloudcode-pa.googleapis.com",
            // Antigravity uses the daily Cloud Code endpoint (seen in its logs).
            Provider::CloudCodeDaily => "https://daily-cloudcode-pa.googleapis.com",
            Provider::XAi => "https://api.x.ai",
            Provider::Mistral => "https://api.mistral.ai",
            // Kimi Code regions: mainland-cn and global (from Kimi Code's
            // KIMI_REGION_PROFILES).
            Provider::Kimi => "https://api.kimi.com/coding",
            Provider::KimiGlobal => "https://api.kimi.ai/coding",
            Provider::Moonshot => "https://api.moonshot.ai",
            Provider::MoonshotCn => "https://api.moonshot.cn",
            Provider::Copilot => "https://api.githubcopilot.com",
            Provider::CopilotBusiness => "https://api.business.githubcopilot.com",
            Provider::CopilotEnterprise => "https://api.enterprise.githubcopilot.com",
            Provider::CopilotCompletions => "https://copilot-proxy.githubusercontent.com",
            Provider::ZaiAnthropic => "https://api.z.ai/api/anthropic",
        }
    }
}

/// Longer prefixes first so `/copilot-business` is not taken as `/copilot`.
const PREFIXES: &[(&str, Provider)] = &[
    ("/copilot-business", Provider::CopilotBusiness),
    ("/copilot-enterprise", Provider::CopilotEnterprise),
    ("/copilot", Provider::Copilot),
    ("/anthropic", Provider::Anthropic),
    ("/openai", Provider::OpenAi),
    ("/chatgpt", Provider::ChatGpt),
    ("/gemini", Provider::Gemini),
    ("/cloudcode-daily", Provider::CloudCodeDaily),
    ("/cloudcode", Provider::CloudCode),
    ("/xai", Provider::XAi),
    ("/mistral", Provider::Mistral),
    ("/kimi-global", Provider::KimiGlobal),
    ("/kimi", Provider::Kimi),
    ("/moonshot-cn", Provider::MoonshotCn),
    ("/moonshot", Provider::Moonshot),
    ("/zai", Provider::ZaiAnthropic),
];

/// Codex prefix. Codex sends the same paths (`/responses`, `/models`) for
/// both login types; the upstream is picked from two fixed hosts by whether
/// the request carries ChatGPT credentials.
const CODEX_PREFIX: &str = "/codex";

/// For agents that send several providers through one base URL (OpenHands,
/// Goose via LiteLLM): the provider is picked from the request's auth style,
/// among fixed hosts only.
const AUTO_PREFIX: &str = "/auto";

/// What the proxy knows about a request's credentials (never their values).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AuthHints {
    /// `chatgpt-account-id` header or a JWT bearer (ChatGPT login).
    pub chatgpt: bool,
    /// `x-api-key`, `anthropic-version`, or `Bearer sk-ant-...`.
    pub anthropic: bool,
    /// `x-goog-api-key` header.
    pub google: bool,
    /// Provider implied by the client itself (user-agent / client headers),
    /// for requests sent to the bare origin.
    pub client: Option<Provider>,
    /// The request carries any credential (authorization, api-key style
    /// headers, cookies). Unidentified requests WITHOUT credentials (e.g.
    /// Claude Code's `HEAD /api/hello` connectivity check) are harmless to
    /// forward to the default provider.
    pub has_credentials: bool,
}

/// Recognise a client from its user-agent and client-identifying headers.
pub fn client_provider(user_agent: &str, has_copilot_header: bool, anthropic_version: bool) -> Option<Provider> {
    let ua = user_agent.to_ascii_lowercase();
    if anthropic_version || ua.contains("claude-cli/") || ua.contains("claude-code/") {
        Some(Provider::Anthropic)
    } else if has_copilot_header || ua.starts_with("copilot") || ua.contains("githubcopilot") {
        Some(Provider::Copilot)
    } else if ua.contains("mistral-vibe") || ua.contains("mistral-client") {
        Some(Provider::Mistral)
    } else if ua.contains("grok-shell") {
        Some(Provider::XAi)
    } else {
        None
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    pub provider: Provider,
    /// Path to send upstream (prefix stripped), always starting with `/`.
    pub upstream_path: String,
}

/// A request the proxy will not forward.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unroutable;

fn strip<'a>(path: &'a str, prefix: &str) -> Option<&'a str> {
    let rest = path.strip_prefix(prefix)?;
    (rest.is_empty() || rest.starts_with('/')).then_some(rest)
}

fn non_empty(rest: &str) -> String {
    if rest.is_empty() {
        "/".into()
    } else {
        rest.to_string()
    }
}

pub fn resolve(path: &str, auth: AuthHints) -> Result<Route, Unroutable> {
    if let Some(rest) = strip(path, CODEX_PREFIX) {
        return Ok(if auth.chatgpt {
            Route { provider: Provider::ChatGpt, upstream_path: format!("/backend-api/codex{rest}") }
        } else {
            Route { provider: Provider::OpenAi, upstream_path: format!("/v1{rest}") }
        });
    }
    if let Some(rest) = strip(path, AUTO_PREFIX) {
        // Only positively identified credential styles; a plain bearer
        // token could belong to any provider, so it is refused, not guessed.
        let provider = if auth.chatgpt {
            Provider::ChatGpt
        } else if auth.anthropic {
            Provider::Anthropic
        } else if auth.google {
            Provider::Gemini
        } else {
            return Err(Unroutable);
        };
        return Ok(Route { provider, upstream_path: non_empty(rest) });
    }
    for (prefix, provider) in PREFIXES {
        if let Some(rest) = strip(path, prefix) {
            let mut provider = *provider;
            // Copilot inline completions live on a separate host.
            if matches!(provider, Provider::Copilot | Provider::CopilotBusiness | Provider::CopilotEnterprise)
                && rest.starts_with("/v1/engines/")
            {
                provider = Provider::CopilotCompletions;
            }
            return Ok(Route { provider, upstream_path: non_empty(rest) });
        }
    }
    // Bare origin: only forward when the client (or its credential style)
    // identifies the provider.
    let provider = auth
        .client
        .or(auth.anthropic.then_some(Provider::Anthropic))
        .or((!auth.has_credentials).then_some(Provider::Anthropic))
        .ok_or(Unroutable)?;
    let provider = if provider == Provider::Copilot && path.starts_with("/v1/engines/") {
        Provider::CopilotCompletions
    } else {
        provider
    };
    Ok(Route { provider, upstream_path: path.to_string() })
}

/// Build the full upstream URL, keeping the query string verbatim.
pub fn upstream_url(route: &Route, query: Option<&str>) -> String {
    let mut url = format!("{}{}", route.provider.upstream(), route.upstream_path);
    if let Some(q) = query {
        if !q.is_empty() {
            url.push('?');
            url.push_str(q);
        }
    }
    url
}

/// Remove secrets from a query string before it is stored (Gemini API keys
/// travel as `?key=...`).
pub fn redact_query(query: &str) -> String {
    query
        .split('&')
        .map(|pair| {
            let name = pair.split('=').next().unwrap_or("");
            let lower = name.to_ascii_lowercase();
            if matches!(lower.as_str(), "key" | "api_key" | "apikey" | "access_token" | "token") {
                format!("{name}=[REDACTED]")
            } else {
                pair.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("&")
}

#[cfg(test)]
mod tests {
    use super::*;

    const NONE: AuthHints = AuthHints { chatgpt: false, anthropic: false, google: false, client: None, has_credentials: true };
    const CLAUDE: AuthHints =
        AuthHints { chatgpt: false, anthropic: true, google: false, client: Some(Provider::Anthropic), has_credentials: true };

    #[test]
    fn bare_path_goes_to_anthropic_only_for_anthropic_clients() {
        let r = resolve("/v1/messages", CLAUDE).unwrap();
        assert_eq!(r.provider, Provider::Anthropic);
        assert_eq!(r.upstream_path, "/v1/messages");
        // Unknown client on the bare origin: refused, never guessed.
        assert_eq!(resolve("/v1/datalake/events", NONE), Err(Unroutable));
        assert_eq!(resolve("/", NONE), Err(Unroutable));
        // ...but a credential-free probe is harmless to forward.
        let probe = AuthHints { has_credentials: false, ..NONE };
        assert_eq!(resolve("/api/hello", probe).unwrap().provider, Provider::Anthropic);
    }

    #[test]
    fn bare_path_side_requests_follow_the_client() {
        let copilot = AuthHints { client: client_provider("copilot-cli/1.0.114", true, false), ..NONE };
        assert_eq!(upstream_url(&resolve("/mcp/readonly", copilot).unwrap(), None), "https://api.githubcopilot.com/mcp/readonly");
        let vibe = AuthHints { client: client_provider("mistral-client-python/Mistral-Vibe/3.1.4", false, false), ..NONE };
        assert_eq!(upstream_url(&resolve("/v1/datalake/events", vibe).unwrap(), None), "https://api.mistral.ai/v1/datalake/events");
        let grok = AuthHints { client: client_provider("grok-shell/1.0.89 (linux; x86_64)", false, false), ..NONE };
        assert_eq!(resolve("/", grok).unwrap().provider, Provider::XAi);
        assert_eq!(client_provider("claude-cli/2.1.329 (external, sdk-cli)", false, false), Some(Provider::Anthropic));
        assert_eq!(client_provider("python-httpx/0.27", false, false), None);
    }

    #[test]
    fn prefixes_are_stripped() {
        let r = resolve("/chatgpt/backend-api/codex/responses", NONE).unwrap();
        assert_eq!(r.provider, Provider::ChatGpt);
        assert_eq!(r.upstream_path, "/backend-api/codex/responses");
        let r = resolve("/openai/v1/responses", NONE).unwrap();
        assert_eq!(r.provider, Provider::OpenAi);
        assert_eq!(r.upstream_path, "/v1/responses");
    }

    #[test]
    fn prefix_must_be_a_whole_segment() {
        assert_eq!(resolve("/openaix/v1", NONE), Err(Unroutable));
        assert_eq!(resolve("/openaix/v1", CLAUDE).unwrap().upstream_path, "/openaix/v1");
    }

    #[test]
    fn codex_picks_upstream_by_auth() {
        let r = resolve("/codex/responses", AuthHints { chatgpt: true, ..NONE }).unwrap();
        assert_eq!(r.provider, Provider::ChatGpt);
        assert_eq!(r.upstream_path, "/backend-api/codex/responses");
        let r = resolve("/codex/responses", NONE).unwrap();
        assert_eq!(r.provider, Provider::OpenAi);
        assert_eq!(r.upstream_path, "/v1/responses");
    }

    #[test]
    fn auto_picks_provider_by_auth_style() {
        assert_eq!(resolve("/auto/v1/messages", AuthHints { anthropic: true, ..NONE }).unwrap().provider, Provider::Anthropic);
        assert_eq!(resolve("/auto/v1/chat/completions", NONE), Err(Unroutable));
        assert_eq!(resolve("/auto/v1beta/models/x:generateContent", AuthHints { google: true, ..NONE }).unwrap().provider, Provider::Gemini);
    }

    #[test]
    fn new_providers() {
        let cases = [
            ("/xai/v1/chat/completions", "https://api.x.ai/v1/chat/completions"),
            ("/mistral/v1/chat/completions", "https://api.mistral.ai/v1/chat/completions"),
            ("/kimi/v1/chat/completions", "https://api.kimi.com/coding/v1/chat/completions"),
            ("/kimi-global/v1/chat/completions", "https://api.kimi.ai/coding/v1/chat/completions"),
            ("/copilot/chat/completions", "https://api.githubcopilot.com/chat/completions"),
            ("/copilot-business/responses", "https://api.business.githubcopilot.com/responses"),
            ("/copilot/v1/engines/gpt/completions", "https://copilot-proxy.githubusercontent.com/v1/engines/gpt/completions"),
            ("/zai/v1/messages", "https://api.z.ai/api/anthropic/v1/messages"),
            ("/cloudcode/v1internal:streamGenerateContent", "https://cloudcode-pa.googleapis.com/v1internal:streamGenerateContent"),
            ("/cloudcode-daily/v1internal:loadCodeAssist", "https://daily-cloudcode-pa.googleapis.com/v1internal:loadCodeAssist"),
        ];
        for (path, want) in cases {
            assert_eq!(upstream_url(&resolve(path, NONE).unwrap(), None), want, "{path}");
        }
    }

    #[test]
    fn query_kept_and_redacted() {
        let r = resolve("/gemini/v1beta/models/x:streamGenerateContent", NONE).unwrap();
        assert_eq!(
            upstream_url(&r, Some("alt=sse&key=abc")),
            "https://generativelanguage.googleapis.com/v1beta/models/x:streamGenerateContent?alt=sse&key=abc"
        );
        assert_eq!(redact_query("alt=sse&key=abc"), "alt=sse&key=[REDACTED]");
    }
}
