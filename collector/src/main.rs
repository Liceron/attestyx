//! `attestyx` — laptop layer for coding-agent governance.
//!
//! A pass-through proxy that records every request/response between coding
//! agents and model providers, plus a session-file reader. Nothing the
//! developer sends is changed. The only enforcement is the organisation's
//! skills / plugins / MCP policy in block mode (see `policy.rs`).

mod agents;
mod codec;
mod collector;
mod config;
mod extract;
mod policy;
mod proxy;
mod report;
mod routes;
mod setup;
mod store;
mod sync;
mod wrap;

use anyhow::Result;
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "attestyx", version, about = "Coding-agent governance: local recording proxy")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the recording proxy in the foreground.
    Proxy {
        #[arg(long, default_value_t = config::DEFAULT_PORT)]
        port: u16,
    },
    /// Launch a coding agent with its traffic routed through the proxy.
    /// Starts the proxy in-process if one is not already running.
    ///
    /// Example: attestyx wrap claude -- -p "hello"
    Wrap {
        /// Agent name (see `attestyx agents`).
        agent: String,
        #[arg(long, default_value_t = config::DEFAULT_PORT)]
        port: u16,
        /// Arguments passed to the agent (put them after `--`).
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// List supported coding agents, how each is routed, and what is installed.
    Agents,
    /// Configure an agent that is set up through a settings file or UI
    /// (VS Code extensions, desktop apps). Dry run unless --apply / --undo.
    Setup {
        agent: String,
        #[arg(long, default_value_t = config::DEFAULT_PORT)]
        port: u16,
        /// Make the change (the original file is backed up first).
        #[arg(long, conflicts_with = "undo")]
        apply: bool,
        /// Restore the backed-up original.
        #[arg(long)]
        undo: bool,
        /// With --undo: restore even if the file was edited after --apply.
        #[arg(long, requires = "undo")]
        force: bool,
    },
    /// List recently recorded exchanges.
    Log {
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// Read agent session files (Claude Code, Codex, Gemini CLI, OpenCode).
    Collect {
        /// Run one pass and exit.
        #[arg(long)]
        once: bool,
        /// Also import history that existed before the collector started.
        #[arg(long)]
        backfill: bool,
        #[arg(long, default_value_t = 2)]
        interval_secs: u64,
    },
    /// Proxy + session reader together (the background service IT installs).
    Daemon {
        #[arg(long, default_value_t = config::DEFAULT_PORT)]
        port: u16,
        #[arg(long)]
        backfill: bool,
    },
    /// List agent sessions found on disk and whether the proxy saw them.
    Sessions {
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// Sessions whose model traffic did not go through the proxy.
    Bypass {
        #[arg(long, default_value_t = 200)]
        limit: usize,
    },
    /// Register this laptop with an Attestyx server (once).
    Enroll {
        #[arg(long)]
        server: String,
        /// Enrollment token from the server administrator.
        #[arg(long)]
        token: String,
    },
    /// Send everything not yet sent to the server, then exit.
    Sync,
    /// Show server connection and how many records are waiting to be sent.
    Status,
    /// Show the cached skills / plugins / MCP policy (--refresh downloads it first).
    Policy {
        #[arg(long)]
        refresh: bool,
    },
    /// Re-run extraction over all stored exchanges (after an upgrade).
    Reindex,
    /// Show one recorded exchange (summary, headers, and optionally bodies).
    Show {
        id: String,
        /// Print the full decoded request and response bodies.
        #[arg(long)]
        bodies: bool,
    },
}

/// Logs go to stderr, except under `attestyx wrap`: there the agent owns the
/// terminal (full-screen TUI), so logs go to `<data dir>/wrap.log`.
fn init_tracing(to_file: bool) {
    let filter = tracing_subscriber::EnvFilter::try_from_env("ATTESTYX_LOG")
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    if to_file {
        let dir = config::data_dir();
        let _ = std::fs::create_dir_all(&dir);
        if let Ok(file) = std::fs::OpenOptions::new().create(true).append(true).open(dir.join("wrap.log")) {
            tracing_subscriber::fmt()
                .with_env_filter(filter)
                .with_ansi(false)
                .with_writer(std::sync::Mutex::new(file))
                .init();
            return;
        }
    }
    tracing_subscriber::fmt().with_env_filter(filter).with_writer(std::io::stderr).init();
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    init_tracing(matches!(cli.command, Command::Wrap { .. }));
    match cli.command {
        Command::Proxy { port } => {
            let recorder = store::spawn_writer(&config::db_path())?;
            let listener = proxy::bind(port).await?;
            tracing::info!(
                "attestyx proxy on http://{} (db: {})",
                listener.local_addr()?,
                config::db_path().display()
            );
            proxy::serve(listener, recorder).await
        }
        Command::Wrap { agent, port, args } => {
            let code = wrap::run(&agent, port, &args).await?;
            std::process::exit(code);
        }
        Command::Log { limit } => cmd_log(limit),
        Command::Enroll { server, token } => {
            let cfg = sync::enroll(&server, &token).await?;
            println!("enrolled with {} as device {}", cfg.server_url, cfg.device_id);
            println!("device key saved to {}", sync::config_path().display());
            Ok(())
        }
        Command::Sync => {
            let cfg = sync::load_config().ok_or_else(|| anyhow::anyhow!("not enrolled: run `attestyx enroll --server URL --token TOKEN`"))?;
            match sync::fetch_policy(&cfg).await {
                Ok(v) => println!("policy v{v} downloaded"),
                Err(e) => eprintln!("policy download failed: {e:#}"),
            }
            let s = sync::sync_once(&config::db_path(), &cfg, false).await?;
            println!("sent {} exchanges, {} session events, {} violations to {}", s.exchanges, s.session_events, s.violations, cfg.server_url);
            Ok(())
        }
        Command::Status => {
            match sync::load_config() {
                Some(c) => println!("server: {} (device {})", c.server_url, c.device_id),
                None => println!("server: not enrolled"),
            }
            let (x, e, v) = sync::pending(&store::open(&config::db_path())?)?;
            println!("waiting to send: {x} exchanges, {e} session events, {v} violations");
            Ok(())
        }
        Command::Policy { refresh } => {
            if refresh {
                let cfg = sync::load_config().ok_or_else(|| anyhow::anyhow!("not enrolled"))?;
                sync::fetch_policy(&cfg).await?;
            }
            match policy::current() {
                None => println!("no policy cached ({}): nothing is blocked or reported", policy::cache_path().display()),
                Some(p) => {
                    println!(
                        "policy v{}: mode={}, block_unreviewed={}",
                        p.version, p.mode, p.block_unreviewed
                    );
                    for e in &p.entries {
                        println!("  {:<10} {:<8} {:<11} {}", e.state, e.agent, e.kind, e.name);
                    }
                }
            }
            Ok(())
        }
        Command::Agents => cmd_agents(),
        Command::Setup { agent, port, apply, undo, force } => cmd_setup(&agent, port, apply, undo, force),
        Command::Collect { once, backfill, interval_secs } => {
            let mut c = collector::Collector::new(
                store::open(&config::db_path())?,
                collector::Options { backfill, home: config::home_dir() },
            );
            if once {
                let n = c.poll()?;
                println!("collected {n} session events");
                Ok(())
            } else {
                tokio::task::spawn_blocking(move || c.run_forever(std::time::Duration::from_secs(interval_secs)))
                    .await?
            }
        }
        Command::Daemon { port, backfill } => {
            let mut c = collector::Collector::new(
                store::open(&config::db_path())?,
                collector::Options { backfill, home: config::home_dir() },
            );
            std::thread::Builder::new()
                .name("attestyx-collector".into())
                .spawn(move || {
                    if let Err(e) = c.run_forever(std::time::Duration::from_secs(2)) {
                        tracing::error!("collector stopped: {e:#}");
                    }
                })?;
            let recorder = store::spawn_writer(&config::db_path())?;
            let listener = proxy::bind(port).await?;
            tokio::spawn(sync::run_shipper(config::db_path()));
            tokio::spawn(sync::run_policy_refresher());
            tracing::info!(
                "attestyx daemon: proxy on http://{} + session reader + shipper ({})",
                listener.local_addr()?,
                sync::load_config().map(|c| c.server_url).unwrap_or_else(|| "not enrolled".into())
            );
            proxy::serve(listener, recorder).await
        }
        Command::Sessions { limit } => {
            report::print_sessions(&report::sessions(&store::open(&config::db_path())?, limit)?, false);
            Ok(())
        }
        Command::Bypass { limit } => {
            report::print_sessions(&report::sessions(&store::open(&config::db_path())?, limit)?, true);
            Ok(())
        }
        Command::Reindex => {
            let n = store::reindex(&store::open(&config::db_path())?)?;
            println!("re-extracted {n} exchanges");
            Ok(())
        }
        Command::Show { id, bodies } => cmd_show(&id, bodies),
    }
}

fn cmd_agents() -> Result<()> {
    println!("{:<14} {:<32} {:<7} {:<9} {}", "AGENT", "NAME", "HOW", "TESTED", "INSTALLED / NOTE");
    for a in agents::AGENTS {
        let how = match a.kind {
            agents::Kind::Launch => "wrap",
            agents::Kind::Setup => "setup",
            agents::Kind::Manual => "manual",
        };
        let tested = a.tested.label();
        let installed = match a.kind {
            agents::Kind::Launch => wrap::installed_program(a).map(|p| format!("yes ({p})")).unwrap_or_else(|| "no".into()),
            _ => "-".into(),
        };
        println!("{:<14} {:<32} {:<7} {:<9} {}", a.name, a.display, how, tested, installed);
        println!("{:<14} {}", "", a.note);
    }
    println!("\nTESTED: live = real account; routing = real agent run through attestyx with fake keys, its model request reached the right provider; partial = only side requests seen (needs a real login for chat); no = not testable here (GUI / paid login).");
    println!("\nwrap:   attestyx wrap <agent> -- <agent args>\nsetup:  attestyx setup <agent> [--apply | --undo]   (needs `attestyx daemon` running)\nmanual: attestyx setup <agent> prints what to enter in the agent's settings");
    Ok(())
}

fn cmd_setup(agent: &str, port: u16, apply: bool, undo: bool, force: bool) -> Result<()> {
    let info = agents::find(agent).ok_or_else(|| anyhow::anyhow!("unknown agent '{agent}' (see `attestyx agents`)"))?;
    let base = format!("http://127.0.0.1:{port}");
    match info.kind {
        agents::Kind::Launch if setup::target_path(info.name, &config::home_dir(), &setup::os_env).is_none() => {
            println!("{} is launched through the proxy: attestyx wrap {} -- <args>", info.display, info.name);
            if let Some(text) = agents::manual_instructions(info.name, &base) {
                println!("\n{text}");
            }
            Ok(())
        }
        agents::Kind::Manual => {
            if apply || undo {
                anyhow::bail!("{} is configured in its own settings UI; attestyx cannot change it", info.display);
            }
            println!("{}\n", info.display);
            println!("{}", agents::manual_instructions(info.name, &base).unwrap_or_default());
            println!("\nKeep the proxy running: attestyx daemon --port {port}");
            Ok(())
        }
        agents::Kind::Setup | agents::Kind::Launch => {
            let home = config::home_dir();
            if undo {
                match setup::undo(info.name, &config::data_dir(), force)? {
                    setup::Outcome::Undone { path, deleted } => {
                        println!("{} {}", if deleted { "removed (did not exist before):" } else { "restored original:" }, path.display())
                    }
                    _ => {}
                }
                return Ok(());
            }
            let path = setup::target_path(info.name, &home, &setup::os_env).expect("setup agent has a path");
            println!("{}: {}", info.display, path.display());
            for (k, v) in setup::describe(info.name, &base) {
                println!("  set {k} = {v}");
            }
            if !apply {
                if let Some(text) = agents::manual_instructions(info.name, &base) {
                    println!("\n{text}");
                }
                println!("\nDry run. Apply with: attestyx setup {} --apply   (original is backed up; undo with --undo)", info.name);
                return Ok(());
            }
            match setup::apply(info.name, &base, &home, &config::data_dir(), &setup::os_env)? {
                setup::Outcome::Applied { path, first_time } => {
                    println!("\nupdated {}{}", path.display(), if first_time { " (original backed up)" } else { "" });
                    println!("Keep the proxy running: attestyx daemon --port {port}. Restart {} to pick up the change.", info.display);
                }
                _ => {}
            }
            Ok(())
        }
    }
}

fn cmd_log(limit: usize) -> Result<()> {
    let conn = store::open(&config::db_path())?;
    let mut stmt = conn.prepare(
        "SELECT id, started_at, provider, method, path, status, duration_ms, complete, error, summary
         FROM exchanges ORDER BY started_at DESC LIMIT ?1",
    )?;
    let rows = stmt.query_map([limit as i64], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, String>(4)?,
            r.get::<_, Option<u16>>(5)?,
            r.get::<_, Option<i64>>(6)?,
            r.get::<_, i64>(7)?,
            r.get::<_, Option<String>>(8)?,
            r.get::<_, Option<String>>(9)?,
        ))
    })?;
    for row in rows {
        let (id, at, provider, method, path, status, ms, complete, error, summary) = row?;
        let status = status.map(|s| s.to_string()).unwrap_or_else(|| "-".into());
        let flag = if complete == 1 { "" } else { " [incomplete]" };
        println!(
            "{}  {}  {:<9} {} {}  {}  {}ms{}",
            &id[..8],
            at,
            provider,
            method,
            path,
            status,
            ms.unwrap_or(0),
            flag
        );
        if let Some(e) = error {
            println!("          error: {e}");
        }
        if let Some(s) = summary.and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok()) {
            println!("          {}", extract::one_line(&s));
        }
    }
    Ok(())
}

fn cmd_show(id_prefix: &str, bodies: bool) -> Result<()> {
    let conn = store::open(&config::db_path())?;
    let pattern = format!("{id_prefix}%");
    let row = conn.query_row(
        "SELECT id, started_at, provider, method, path, status, duration_ms, complete, error,
                upstream_request_id, req_headers, resp_headers, req_body, resp_body, summary
         FROM exchanges WHERE id LIKE ?1 ORDER BY started_at DESC LIMIT 1",
        [pattern],
        |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, Option<u16>>(5)?,
                r.get::<_, Option<i64>>(6)?,
                r.get::<_, i64>(7)?,
                r.get::<_, Option<String>>(8)?,
                r.get::<_, Option<String>>(9)?,
                r.get::<_, Option<String>>(10)?,
                r.get::<_, Option<String>>(11)?,
                r.get::<_, Option<Vec<u8>>>(12)?,
                r.get::<_, Option<Vec<u8>>>(13)?,
                r.get::<_, Option<String>>(14)?,
            ))
        },
    )?;
    let (id, at, provider, method, path, status, ms, complete, error, req_id, reqh, resph, reqb, respb, summary) = row;
    println!("id:          {id}");
    println!("started:     {at}  ({}ms, complete={})", ms.unwrap_or(0), complete == 1);
    println!("request:     {provider} {method} {path} -> {}", status.map(|s| s.to_string()).unwrap_or("-".into()));
    println!("upstream id: {}", req_id.unwrap_or_default());
    if let Some(e) = error {
        println!("error:       {e}");
    }
    println!("req headers: {}", reqh.unwrap_or_default());
    println!("resp headers:{}", resph.unwrap_or_default());
    if let Some(s) = summary.and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok()) {
        println!("summary:\n{}", serde_json::to_string_pretty(&s)?);
    }
    if bodies {
        let req = codec::unpack(&reqb.unwrap_or_default());
        let resp = codec::unpack(&respb.unwrap_or_default());
        println!("----- request body ({} bytes) -----", req.len());
        println!("{}", String::from_utf8_lossy(&req));
        println!("----- response body ({} bytes) -----", resp.len());
        println!("{}", String::from_utf8_lossy(&resp));
    }
    Ok(())
}
