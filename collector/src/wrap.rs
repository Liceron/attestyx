//! `attestyx wrap <agent>`: run a coding agent with its model traffic routed
//! through the local proxy. Only the child process environment / command
//! line is changed; no agent config file on disk is modified.
//! Per-agent recipes live in `agents.rs`.

use std::path::PathBuf;
use std::time::Duration;

use anyhow::{bail, Context, Result};

use crate::agents::{self, Kind};
use crate::{config, proxy, store};

fn on_path(program: &str) -> Option<PathBuf> {
    let paths = std::env::var_os("PATH")?;
    std::env::split_paths(&paths).map(|d| d.join(program)).find(|p| p.is_file())
}

/// First installed program for the agent (e.g. `kimi`, then `kimi-cli`).
/// `ATTESTYX_<AGENT>_BIN` overrides (e.g. ATTESTYX_ANTIGRAVITY_IDE_BIN for a
/// tarball install); entries with a `/` are absolute install locations.
pub fn installed_program(info: &agents::AgentInfo) -> Option<String> {
    let var = format!("ATTESTYX_{}_BIN", info.name.to_ascii_uppercase().replace('-', "_"));
    if let Some(p) = std::env::var_os(&var).map(PathBuf::from).filter(|p| p.is_file()) {
        return Some(p.to_string_lossy().into_owned());
    }
    info.programs.iter().find_map(|p| {
        if p.contains('/') {
            std::path::Path::new(p).is_file().then(|| p.to_string())
        } else {
            on_path(p).map(|_| p.to_string())
        }
    })
}

/// Is a desktop agent already running? (A second launch of a single-instance
/// Electron app hands over to the running one and loses our environment.)
fn already_running(agent: &str) -> bool {
    if agent != "antigravity-ide" {
        return false;
    }
    // The IDE's language server runs with `--subclient_type hub`; the agy
    // CLI's does not.
    let is_ide_ls = |cmd: &str| cmd.contains("language_server") && cmd.contains("--subclient_type") && cmd.contains("hub");
    if let Ok(rd) = std::fs::read_dir("/proc") {
        return rd.flatten().any(|e| {
            std::fs::read(e.path().join("cmdline"))
                .map(|b| is_ide_ls(&String::from_utf8_lossy(&b).replace('\0', " ")))
                .unwrap_or(false)
        });
    }
    std::process::Command::new("pgrep")
        .args(["-f", "language_server.*--subclient_type hub"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

async fn proxy_running(port: u16) -> bool {
    let url = format!("http://127.0.0.1:{port}{}", proxy::HEALTH_PATH);
    let Ok(client) = reqwest::Client::builder().timeout(Duration::from_millis(800)).build() else {
        return false;
    };
    match client.get(url).send().await {
        Ok(r) if r.status().is_success() => r
            .bytes()
            .await
            .ok()
            .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
            .map(|v| v.get("service").and_then(|s| s.as_str()) == Some("attestyx"))
            .unwrap_or(false),
        _ => false,
    }
}

pub async fn run(agent: &str, port: u16, args: &[String]) -> Result<i32> {
    let Some(info) = agents::find(agent) else {
        let names: Vec<_> = agents::AGENTS.iter().map(|a| a.name).collect();
        bail!("unknown agent '{agent}'. Known: {}", names.join(", "));
    };
    if info.kind != Kind::Launch {
        bail!(
            "{} is configured through its settings, not launched. Run `attestyx setup {}` (and keep `attestyx daemon` running).",
            info.display,
            info.name
        );
    }
    let base = format!("http://127.0.0.1:{port}");
    let ctx = agents::Ctx::detect(&config::home_dir());
    let launch = agents::launch(info.name, &base, &ctx).expect("launch agents have a recipe");
    let program = installed_program(info).with_context(|| {
        format!(
            "{} is not installed (looked for: {}; or set ATTESTYX_{}_BIN)",
            info.display,
            info.programs.join(", "),
            info.name.to_ascii_uppercase().replace('-', "_")
        )
    })?;
    if already_running(info.name) {
        bail!("{} is already running. Quit it completely, then run this again.", info.display);
    }
    if info.tested != agents::Tested::Live {
        tracing::warn!("{}: routing tested with fake keys only (tested={})", info.display, info.tested.label());
    }

    // Reuse a running proxy (e.g. the background service) or start one in
    // this process for the lifetime of the agent.
    let mut own_recorder = None;
    if proxy_running(port).await {
        tracing::debug!("using running attestyx proxy on port {port}");
    } else {
        let listener = proxy::bind(port)
            .await
            .with_context(|| format!("port {port} is in use by something that is not attestyx"))?;
        let recorder = store::spawn_writer(&config::db_path())?;
        own_recorder = Some(recorder.clone());
        tokio::spawn(async move {
            if let Err(e) = proxy::serve(listener, recorder).await {
                tracing::error!("proxy stopped: {e:#}");
            }
        });
        tracing::info!("attestyx proxy started on {base}");
        // No daemon is keeping the policy fresh: refresh it once (bounded
        // wait; on failure the cached copy applies).
        if let Some(cfg) = crate::sync::load_config() {
            match tokio::time::timeout(Duration::from_secs(5), crate::sync::fetch_policy(&cfg)).await {
                Ok(Ok(_)) => {}
                Ok(Err(e)) => tracing::warn!("policy refresh failed (using cached policy): {e:#}"),
                Err(_) => tracing::warn!("policy refresh timed out (using cached policy)"),
            }
        }
    }

    for w in &launch.warnings {
        eprintln!("attestyx: {w}");
        tracing::warn!("{w}");
    }

    let mut cmd = tokio::process::Command::new(&program);
    cmd.args(&launch.pre_args).args(args);
    for k in &launch.env_remove {
        cmd.env_remove(k);
    }
    for (k, v) in &launch.env {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().with_context(|| format!("failed to start '{program}'"))?;

    // Ctrl-C goes to the whole foreground process group; the agent handles
    // it. We just keep the proxy alive until the agent exits.
    let status = loop {
        tokio::select! {
            s = child.wait() => break s?,
            _ = tokio::signal::ctrl_c() => continue,
        }
    };

    // Make sure the last exchange is on disk before the in-process proxy
    // goes away. A short grace period lets a just-finished stream deliver
    // its record first.
    if let Some(rec) = own_recorder {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let ok = tokio::task::spawn_blocking(move || rec.flush(Duration::from_secs(10))).await.unwrap_or(false);
        if !ok {
            tracing::warn!("recorder did not confirm flush before exit");
        }
    }
    Ok(status.code().unwrap_or(1))
}
