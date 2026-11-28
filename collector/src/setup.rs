//! `attestyx setup <agent>` for agents configured through a settings file
//! (desktop apps / IDE extensions that `attestyx wrap` cannot launch).
//!
//! * no flag   — show the file and the exact change (dry run)
//! * --apply   — make the change; the original file is saved first
//! * --undo    — put the original back. Refuses if the file was edited after
//!   `--apply` (unless --force), so a developer's later changes are never
//!   silently thrown away.
//!
//! The agent then needs the proxy running (`attestyx daemon`).

use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub type GetEnv<'a> = &'a dyn Fn(&str) -> Option<String>;

pub fn os_env(k: &str) -> Option<String> {
    std::env::var(k).ok().filter(|v| !v.is_empty())
}

pub fn target_path(agent: &str, home: &Path, env: GetEnv) -> Option<PathBuf> {
    Some(match agent {
        "vscode-claude" => env("CLAUDE_CONFIG_DIR").map(PathBuf::from).unwrap_or_else(|| home.join(".claude")).join("settings.json"),
        "vscode" => vscode_user_dir(home, env).join("settings.json"),
        "grok-build" => env("GROK_HOME").map(PathBuf::from).unwrap_or_else(|| home.join(".grok")).join("config.toml"),
        "omp" => env("PI_CODING_AGENT_DIR").map(PathBuf::from).unwrap_or_else(|| home.join(".omp/agent")).join("models.yml"),
        "gemini" => home.join(".gemini/settings.json"),
        // systemd user environment: applies to the graphical session on
        // Linux desktops, so the IDE gets it however it is launched.
        "antigravity-ide" if cfg!(target_os = "linux") => {
            env("XDG_CONFIG_HOME").map(PathBuf::from).unwrap_or_else(|| home.join(".config")).join("environment.d/attestyx-antigravity.conf")
        }
        "kimi" => env("KIMI_CODE_HOME").map(PathBuf::from).unwrap_or_else(|| home.join(".kimi-code")).join("config.toml"),
        _ => return None,
    })
}

fn vscode_user_dir(home: &Path, env: GetEnv) -> PathBuf {
    if cfg!(target_os = "macos") {
        home.join("Library/Application Support/Code/User")
    } else if cfg!(windows) {
        env("APPDATA").map(PathBuf::from).unwrap_or_else(|| home.join("AppData/Roaming")).join("Code/User")
    } else {
        env("XDG_CONFIG_HOME").map(PathBuf::from).unwrap_or_else(|| home.join(".config")).join("Code/User")
    }
}

/// Values the edit writes, for display.
pub fn describe(agent: &str, base: &str) -> Vec<(String, String)> {
    match agent {
        "vscode-claude" => vec![("env.ANTHROPIC_BASE_URL".into(), base.into())],
        "vscode" => vec![
            ("github.copilot.advanced.debug.overrideProxyUrl".into(), format!("{base}/copilot")),
            ("github.copilot.advanced.debug.overrideCapiUrl".into(), format!("{base}/copilot")),
        ],
        "grok-build" => vec![("[model.grok-build] base_url".into(), format!("{base}/xai/v1"))],
        "omp" => vec![("providers.anthropic.baseUrl".into(), format!("{base}/anthropic"))],
        "antigravity-ide" => vec![("CLOUD_CODE_URL (desktop session)".into(), format!("{base}/cloudcode-daily"))],
        "gemini" => vec![("security.auth.selectedType".into(), "gemini-api-key (lets attestyx wrap route API-key traffic)".into())],
        "kimi" => vec![(
            "[providers.*] base_url for Kimi/Moonshot hosts".into(),
            format!("{base}/kimi-global/v1, {base}/kimi/v1, {base}/moonshot/v1"),
        )],
        _ => vec![],
    }
}

/// Compute the new file content from the current one (pure; tested).
pub fn edit(agent: &str, current: &str, base: &str) -> Result<String> {
    match agent {
        "vscode-claude" => edit_claude_settings(current, base),
        "vscode" => edit_vscode_settings(current, base),
        "grok-build" => edit_grok_toml(current, base),
        "omp" => edit_omp_yaml(current, base),
        "gemini" => edit_gemini_settings(current),
        "antigravity-ide" => Ok(format!("# managed by `attestyx setup antigravity-ide`\nCLOUD_CODE_URL={base}/cloudcode-daily\n")),
        "kimi" => edit_kimi_toml(current, base),
        other => bail!("'{other}' has no settings-file setup"),
    }
}

fn edit_claude_settings(current: &str, base: &str) -> Result<String> {
    let mut v: Value = if current.trim().is_empty() {
        Value::Object(Default::default())
    } else {
        serde_json::from_str(current).context("settings.json is not valid JSON")?
    };
    let obj = v.as_object_mut().ok_or_else(|| anyhow!("settings.json is not a JSON object"))?;
    let env = obj.entry("env").or_insert_with(|| Value::Object(Default::default()));
    let env = env.as_object_mut().ok_or_else(|| anyhow!("settings.json `env` is not an object"))?;
    env.insert("ANTHROPIC_BASE_URL".into(), Value::String(base.into()));
    Ok(serde_json::to_string_pretty(&v)? + "\n")
}

const VS_START: &str = "// --- attestyx: Copilot via local proxy ---";
const VS_END: &str = "// --- end attestyx ---";
const VS_KEYS: [&str; 2] = [
    "github.copilot.advanced.debug.overrideProxyUrl",
    "github.copilot.advanced.debug.overrideCapiUrl",
];

/// VS Code settings are JSONC (comments, trailing commas), so they are not
/// re-serialized: a marked block is inserted right after the opening brace,
/// leaving the rest of the file byte-for-byte unchanged.
fn edit_vscode_settings(current: &str, base: &str) -> Result<String> {
    let text = remove_marked_block(current);
    for key in VS_KEYS {
        if text.contains(&format!("\"{key}\"")) {
            bail!("VS Code settings already set \"{key}\" outside attestyx's block; remove it first");
        }
    }
    let body = if text.trim().is_empty() { "{\n}\n".to_string() } else { text };
    let brace = body.find('{').ok_or_else(|| anyhow!("VS Code settings.json has no opening '{{'"))?;
    let block = format!(
        "\n    {VS_START}\n    \"{}\": \"{base}/copilot\",\n    \"{}\": \"{base}/copilot\",\n    {VS_END}",
        VS_KEYS[0], VS_KEYS[1]
    );
    let (head, tail) = body.split_at(brace + 1);
    Ok(format!("{head}{block}{tail}"))
}

fn remove_marked_block(text: &str) -> String {
    let (Some(a), Some(b)) = (text.find(VS_START), text.find(VS_END)) else { return text.to_string() };
    if b < a {
        return text.to_string();
    }
    // Remove from the start of the start-marker's line to the end of the end-marker's line.
    let line_start = text[..a].rfind('\n').unwrap_or(0);
    let end = b + VS_END.len();
    format!("{}{}", &text[..line_start], &text[end..])
}

fn edit_grok_toml(current: &str, base: &str) -> Result<String> {
    let mut doc: toml_edit::DocumentMut = current.parse().context("config.toml is not valid TOML")?;
    let model = doc.entry("model").or_insert(toml_edit::table());
    let model = model.as_table_mut().ok_or_else(|| anyhow!("`model` in config.toml is not a table"))?;
    model.set_implicit(true);
    let gb = model.entry("grok-build").or_insert(toml_edit::table());
    let gb = gb.as_table_mut().ok_or_else(|| anyhow!("`model.grok-build` is not a table"))?;
    gb["base_url"] = toml_edit::value(format!("{base}/xai/v1"));
    Ok(doc.to_string())
}

/// Pin Gemini's auth choice to API key. Refuses to override a different
/// existing choice (e.g. "Login with Google").
fn edit_gemini_settings(current: &str) -> Result<String> {
    let mut v: Value = if current.trim().is_empty() {
        Value::Object(Default::default())
    } else {
        serde_json::from_str(current).context("~/.gemini/settings.json is not valid JSON")?
    };
    if let Some(existing) = v.pointer("/security/auth/selectedType").and_then(Value::as_str) {
        if existing != "gemini-api-key" {
            bail!("Gemini auth is already set to '{existing}'; attestyx wrap routes that without changes");
        }
        return Ok(current.to_string());
    }
    let obj = v.as_object_mut().ok_or_else(|| anyhow!("settings.json is not a JSON object"))?;
    let sec = obj.entry("security").or_insert_with(|| Value::Object(Default::default()));
    let sec = sec.as_object_mut().ok_or_else(|| anyhow!("`security` is not an object"))?;
    let auth = sec.entry("auth").or_insert_with(|| Value::Object(Default::default()));
    let auth = auth.as_object_mut().ok_or_else(|| anyhow!("`security.auth` is not an object"))?;
    auth.insert("selectedType".into(), Value::String("gemini-api-key".into()));
    Ok(serde_json::to_string_pretty(&v)? + "\n")
}

/// Kimi Code API-key providers: point base_url at the proxy for known
/// Kimi/Moonshot hosts. Other providers are left untouched.
fn edit_kimi_toml(current: &str, base: &str) -> Result<String> {
    const HOSTS: [(&str, &str); 4] = [
        ("https://api.kimi.ai/coding", "kimi-global"),
        ("https://api.kimi.com/coding", "kimi"),
        ("https://api.moonshot.ai", "moonshot"),
        ("https://api.moonshot.cn", "moonshot-cn"),
    ];
    let mut doc: toml_edit::DocumentMut = current.parse().context("config.toml is not valid TOML")?;
    let Some(providers) = doc.get_mut("providers").and_then(|p| p.as_table_like_mut()) else {
        bail!("no [providers] in Kimi config.toml; nothing to route (run `kimi provider ...` first)");
    };
    let mut changed = 0;
    for (_, prov) in providers.iter_mut() {
        let Some(t) = prov.as_table_like_mut() else { continue };
        let Some(url) = t.get("base_url").and_then(|u| u.as_str()).map(str::to_string) else { continue };
        for (host, prefix) in HOSTS {
            if let Some(rest) = url.strip_prefix(host) {
                t.insert("base_url", toml_edit::value(format!("{base}/{prefix}{rest}")));
                changed += 1;
                break;
            }
        }
    }
    if changed == 0 && !current.contains(base) {
        bail!("no Kimi/Moonshot provider base_url found in config.toml");
    }
    Ok(doc.to_string())
}

fn edit_omp_yaml(current: &str, base: &str) -> Result<String> {
    use serde_yaml::{Mapping, Value as Y};
    let mut root: Y = if current.trim().is_empty() {
        Y::Mapping(Mapping::new())
    } else {
        serde_yaml::from_str(current).context("models.yml is not valid YAML")?
    };
    let root_map = root.as_mapping_mut().ok_or_else(|| anyhow!("models.yml is not a mapping"))?;
    let providers = root_map.entry(Y::from("providers")).or_insert_with(|| Y::Mapping(Mapping::new()));
    let providers = providers.as_mapping_mut().ok_or_else(|| anyhow!("`providers` is not a mapping"))?;
    let anth = providers.entry(Y::from("anthropic")).or_insert_with(|| Y::Mapping(Mapping::new()));
    let anth = anth.as_mapping_mut().ok_or_else(|| anyhow!("`providers.anthropic` is not a mapping"))?;
    anth.insert(Y::from("baseUrl"), Y::from(format!("{base}/anthropic")));
    Ok(format!("# edited by `attestyx setup omp` (original saved by attestyx)\n{}", serde_yaml::to_string(&root)?))
}

// ---------------------------------------------------------------------------
// Apply / undo with backups
// ---------------------------------------------------------------------------

#[derive(Serialize, Deserialize)]
struct State {
    path: PathBuf,
    existed: bool,
    original: String,
    applied: String,
}

fn state_path(data_dir: &Path, agent: &str) -> PathBuf {
    data_dir.join("setup").join(format!("{agent}.json"))
}

pub enum Outcome {
    Applied { path: PathBuf, first_time: bool },
    Undone { path: PathBuf, deleted: bool },
}

pub fn apply(agent: &str, base: &str, home: &Path, data_dir: &Path, env: GetEnv) -> Result<Outcome> {
    let path = target_path(agent, home, env).ok_or_else(|| anyhow!("'{agent}' has no settings-file setup"))?;
    let existed = path.exists();
    let current = if existed { std::fs::read_to_string(&path)? } else { String::new() };
    let new = edit(agent, &current, base)?;

    let sp = state_path(data_dir, agent);
    // Keep the very first original across repeated --apply runs.
    let (orig_existed, original, first_time) = match std::fs::read(&sp) {
        Ok(b) => {
            let st: State = serde_json::from_slice(&b)?;
            (st.existed, st.original, false)
        }
        Err(_) => (existed, current.clone(), true),
    };
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(&path, &new).with_context(|| format!("write {}", path.display()))?;
    std::fs::create_dir_all(sp.parent().unwrap())?;
    let st = State { path: path.clone(), existed: orig_existed, original, applied: new };
    std::fs::write(&sp, serde_json::to_vec_pretty(&st)?)?;
    Ok(Outcome::Applied { path, first_time })
}

pub fn undo(agent: &str, data_dir: &Path, force: bool) -> Result<Outcome> {
    let sp = state_path(data_dir, agent);
    let st: State = serde_json::from_slice(&std::fs::read(&sp).map_err(|_| anyhow!("nothing to undo for '{agent}'"))?)?;
    let now = std::fs::read_to_string(&st.path).unwrap_or_default();
    if now != st.applied && !force {
        bail!(
            "{} was changed after `attestyx setup {agent} --apply`; undo would discard those changes. \
             Re-run with --force to restore the original anyway.",
            st.path.display()
        );
    }
    let deleted = !st.existed;
    if deleted {
        let _ = std::fs::remove_file(&st.path);
    } else {
        std::fs::write(&st.path, &st.original)?;
    }
    std::fs::remove_file(&sp)?;
    Ok(Outcome::Undone { path: st.path, deleted })
}

#[cfg(test)]
mod tests {
    use super::*;

    const B: &str = "http://127.0.0.1:8790";
    fn no_env(_: &str) -> Option<String> {
        None
    }

    #[test]
    fn claude_settings_keeps_other_keys_and_order() {
        let cur = r#"{"model":"opus","env":{"FOO":"1"},"hooks":{}}"#;
        let out = edit("vscode-claude", cur, B).unwrap();
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["env"]["ANTHROPIC_BASE_URL"], B);
        assert_eq!(v["env"]["FOO"], "1");
        let keys: Vec<_> = v.as_object().unwrap().keys().cloned().collect();
        assert_eq!(keys, vec!["model", "env", "hooks"]);
    }

    #[test]
    fn vscode_jsonc_block_inserted_and_idempotent() {
        let cur = "// my settings\n{\n    // comment\n    \"editor.fontSize\": 14,\n}\n";
        let once = edit("vscode", cur, B).unwrap();
        assert!(once.contains("// my settings") && once.contains("// comment") && once.contains("\"editor.fontSize\": 14,"));
        assert!(once.contains(&format!("\"github.copilot.advanced.debug.overrideCapiUrl\": \"{B}/copilot\"")));
        let twice = edit("vscode", &once, B).unwrap();
        assert_eq!(once, twice);
        assert_eq!(edit("vscode", "", B).unwrap().matches(VS_START).count(), 1);
    }

    #[test]
    fn vscode_refuses_if_user_already_set_key() {
        let cur = "{\n \"github.copilot.advanced.debug.overrideProxyUrl\": \"x\"\n}";
        assert!(edit("vscode", cur, B).is_err());
    }

    #[test]
    fn grok_toml_keeps_other_content() {
        let cur = "# my grok config\n[ui]\ntheme = \"dark\"\n";
        let out = edit("grok-build", cur, B).unwrap();
        assert!(out.contains("# my grok config") && out.contains("theme = \"dark\""));
        let doc: toml_edit::DocumentMut = out.parse().unwrap();
        assert_eq!(doc["model"]["grok-build"]["base_url"].as_str(), Some(format!("{B}/xai/v1").as_str()));
    }

    #[test]
    fn omp_yaml_sets_base_url() {
        let cur = "providers:\n  openai:\n    apiKey: x\n";
        let out = edit("omp", cur, B).unwrap();
        let v: serde_yaml::Value = serde_yaml::from_str(&out).unwrap();
        assert_eq!(v["providers"]["anthropic"]["baseUrl"].as_str(), Some(format!("{B}/anthropic").as_str()));
        assert_eq!(v["providers"]["openai"]["apiKey"].as_str(), Some("x"));
    }

    #[test]
    fn gemini_pins_api_key_but_respects_other_choice() {
        let out = edit("gemini", r#"{"ui":{"theme":"x"}}"#, B).unwrap();
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["security"]["auth"]["selectedType"], "gemini-api-key");
        assert_eq!(v["ui"]["theme"], "x");
        assert!(edit("gemini", r#"{"security":{"auth":{"selectedType":"oauth-personal"}}}"#, B).is_err());
    }

    #[test]
    fn kimi_rewrites_known_hosts_only() {
        let cur = "default_model = \"a/b\"\n[providers.kimi-code-plan-global]\nbase_url = \"https://api.kimi.ai/coding/v1\"\ntype = \"openai\"\n\n[providers.other]\nbase_url = \"https://example.com/v1\"\n";
        let out = edit("kimi", cur, B).unwrap();
        assert!(out.contains(&format!("base_url = \"{B}/kimi-global/v1\"")));
        assert!(out.contains("base_url = \"https://example.com/v1\""));
        assert_eq!(edit("kimi", &out, B).unwrap(), out); // idempotent
    }

    #[test]
    fn apply_then_undo_restores_original_and_guards_edits() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let data = tmp.path().join("data");
        let p = target_path("grok-build", &home, &no_env).unwrap();
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, "[ui]\ntheme = \"dark\"\n").unwrap();

        apply("grok-build", B, &home, &data, &no_env).unwrap();
        apply("grok-build", B, &home, &data, &no_env).unwrap(); // second apply keeps first original
        assert!(std::fs::read_to_string(&p).unwrap().contains("xai/v1"));

        // user edits after apply -> undo refuses without force
        std::fs::write(&p, std::fs::read_to_string(&p).unwrap() + "\n# mine\n").unwrap();
        assert!(undo("grok-build", &data, false).is_err());
        undo("grok-build", &data, true).unwrap();
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "[ui]\ntheme = \"dark\"\n");
        assert!(undo("grok-build", &data, false).is_err()); // nothing left to undo
    }

    #[test]
    fn undo_deletes_file_that_did_not_exist() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let data = tmp.path().join("data");
        apply("omp", B, &home, &data, &no_env).unwrap();
        let p = target_path("omp", &home, &no_env).unwrap();
        assert!(p.exists());
        undo("omp", &data, false).unwrap();
        assert!(!p.exists());
    }
}
