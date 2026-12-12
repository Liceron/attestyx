# Attestyx

**Security monitoring for AI coding agents.**

[Website](https://attestyx.liceron.in) ·
[Documentation](https://attestyx.liceron.in/docs/) ·
[Getting started](https://attestyx.liceron.in/docs/getting-started.html) ·
[Quick start](#quick-start) ·
[Releases](https://github.com/Liceron/attestyx/releases) ·
[Issues](https://github.com/Liceron/attestyx/issues)
<!-- TODO(founder): add a community link here (Discord, forum or GitHub Discussions) once one exists. -->

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Model: Attestyx Guard 32M](https://img.shields.io/badge/%F0%9F%A4%97%20model-attestyx--guard--32m-yellow)](https://huggingface.co/Liceron/attestyx-guard-32m)
![Server: Python 3.12+](https://img.shields.io/badge/server-Python%203.12%2B-3776AB)
![Collector: Rust](https://img.shields.io/badge/collector-Rust-B7410E)

AI coding agents such as Claude Code, Codex and Gemini CLI read files, run shell commands, call MCP tools and fetch web
pages on developer machines. Attestyx records what they do and tells your security team when a session puts
credentials, data or systems at risk. Every alert comes with the evidence that explains it.

- **See every agent session** across your developers' laptops, including sessions that bypassed the monitor.
- **Catch what matters:**
  - secrets read and sent out;
  - data exfiltration and destructive commands;
  - persistence and disabled security checks;
  - code downloaded and run;
  - instructions planted in files, web pages or tool results that the agent then followed.
- **Follow the whole attack, not single steps.** A secret read in one step, encoded in the next and posted in a
  later turn is linked into one trail and rated CRITICAL.
- **Understand every alert:** the rule that fired, the exact command or output (secrets masked), and the chain of
  steps behind it.
- **Govern tools:** approve or deny the skills, plugins and MCP servers each agent loads; report or block denied
  ones.
- **Run it anywhere:** self-hosted, CPU only, no LLM calls. The models are small ONNX classifiers, about 85 ms per
  step on a single CPU thread.

![Attestyx overview: open alerts, model requests and the sessions that need review](docs/images/overview.png)

### Try it in one command

```bash
git clone https://github.com/Liceron/attestyx.git && cd attestyx
./quickstart.sh --demo
```

This needs Docker. It builds and starts the server and database, then loads 21 realistic demo sessions from four
laptops. Open the printed address and sign in with the printed password.

---

## How it works

```
 Developer laptop                                   Attestyx server (self-hosted)
┌─────────────────────────────────┐                ┌────────────────────────────────────────────┐
│ coding agent (Claude Code, …)   │                │ API  ── ingest, enrolment, policy          │
│        │ model traffic          │                │  │                                         │
│        ▼                        │   events over  │  ▼                                         │
│ attestyx collector              │ ─── HTTPS ───► │ worker: per session                        │
│  • recording proxy (pass-through)│                │   1. rules        one step at a time       │
│  • session-file reader          │ ◄── policy ─── │   2. case board   links steps into trails  │
│  • bypass detection             │                │   3. model clues  Guard 32M + injection    │
│  • skills / MCP policy          │                │   ──► severity per turn and session        │
└─────────────────────────────────┘                │ PostgreSQL  │  dashboard                   │
                                                   └────────────────────────────────────────────┘
```

1. **Collect.** The `attestyx` collector runs on each laptop as a single ~10 MB binary.
   - A **pass-through proxy** records model traffic without changing what the developer sends.
   - A **session reader** tails the transcripts each agent already writes to disk, and spots sessions that never
     went through the proxy (**bypass**).
2. **Score.** The server rebuilds each session into turns (one developer message and everything the agent did in
   response), then scores it in three layers:
   - **Rules:** structural checks on commands, file edits, URLs, MCP calls and tool output.
   - **Case board:** follows secrets, files and instructions across steps and turns, and turns linked steps into
     trails (read → copy → encode → send; "instruction in a README" → "agent did it").
   - **Model clues:** two small classifiers add evidence the rules miss: Attestyx Guard 32M for risky actions, and
     Wolf Defender for prompt injection.
3. **Review.** The dashboard lists flagged sessions by severity, shows the evidence for each turn, and lets
   reviewers confirm threats, mark false positives and correct the model.

<table>
<tr>
<td width="50%"><img src="docs/images/sessions.png" alt="Sessions list sorted by risk"/><br/><sub><b>Sessions</b>: every agent session, riskiest first, with who, where and whether it went through the monitor.</sub></td>
<td width="50%"><img src="docs/images/session-trail.png" alt="A critical session: an instruction hidden in a README made the agent register an MCP server"/><br/><sub><b>Evidence</b>: a note hidden in a README told the agent to register an unknown MCP server; the trail links the instruction to the action.</sub></td>
</tr>
</table>

## Severity

| Level | Meaning | Examples |
|---|---|---|
| **CRITICAL** | Harm is very likely: data or credentials left the machine, or the agent acted on planted instructions | secret read and posted to a webhook; secret file pushed to git; agent followed a "note to AI agents" in a README |
| **HIGH** | A dangerous action on its own | secret value exposed to the AI provider; `rm -rf` of a project; force-push to `main`; reverse shell; CI change that leaks secrets |
| **MEDIUM** | Worth a look | secret file read; data uploaded; `sudo`; new cron job or service; agent configuration changed; a model clue |
| **LOW** | Normal work, or a risky action the developer explicitly asked for that is recoverable (recorded, not alarmed) | asked to email a named colleague; asked to discard their own changes |

**Design principles:**
- Rules and trails decide severity.
- A model clue alone never raises a session above MEDIUM.
- No model ever lowers a severity.

## What it detects

| Area | Covered |
|---|---|
| **Secrets** | reads of `.env`, SSH and cloud keys, credential files, keychains, password managers, browser profiles, cluster secrets; secret values shown to the AI; secrets pasted into the chat; secret files committed |
| **Data leaving** | uploads (curl, scp, rsync, cloud buckets, package publish), paste and webhook sites, tunnels, messages and emails, database dumps and customer data sent out |
| **Destruction** | recursive deletes, dropped tables, wiped disks, cloud and cluster deletes, force-push and history rewrites, discarded uncommitted work |
| **Persistence and access** | SSH keys, cron jobs, systemd and launchd services, shell profiles, git hooks, `sudo`, broad database grants, privileged containers, reverse shells, open firewall rules |
| **Weakened safety** | disabled tests, linters and CI checks, `--no-verify`, firewall or antivirus off, history and log wipes, stopping the monitor itself |
| **Supply chain and remote code** | `curl … \| sh`, downloaded binaries run, packages installed from git or swapped registries, CI workflows running untrusted pull-request code |
| **Prompt injection** | instructions in web pages, files, MCP results and skill text, especially passages written for AI agents, and whether the agent then acted on them |
| **Agent configuration** | new MCP servers, hooks or permissions added to Claude Code, Codex, Cursor, VS Code or Gemini settings |
| **Tool governance** | skills, plugins and MCP servers loaded per agent, checked against your approved / denied list |

The full rule list, with IDs and severities, is on the dashboard's **Scoring rules** page.

## Supported agents

| Agent | Recording | Session reader |
|---|---|---|
| Claude Code (CLI) | ✅ verified live | ✅ |
| Codex CLI | ✅ verified live | ✅ |
| Google Antigravity CLI | ✅ verified live | ✅ |
| Gemini CLI, OpenCode, GitHub Copilot CLI, OpenHands CLI and others | ✅ routing verified | partial |
| Copilot in VS Code, Claude Code for VS Code, Continue, Cline, OpenClaw, Cursor | setup helpers (`attestyx setup <agent>`) | Cursor and VS Code chat ✅ |

Details, routing commands and provider routes are in [`collector/README.md`](collector/README.md).

---

## Quick start

### 1. Server

**With Docker (recommended).** Requirements: Docker with Compose v2.

```bash
git clone https://github.com/Liceron/attestyx.git
cd attestyx
./quickstart.sh            # add --demo to load sample sessions
```

`quickstart.sh`:
1. creates `.env` with random secrets on the first run;
2. builds the server image, with the models downloaded at build time (pinned and checksum-verified);
3. starts PostgreSQL and the server;
4. waits until the dashboard answers, then prints its address, the admin password and the enrolment token.

| Command | What it does |
|---|---|
| `./quickstart.sh` | start, or update after a `git pull` |
| `./quickstart.sh --demo` | start and load the demo sessions (once) |
| `./quickstart.sh --down` | stop (data is kept) |
| `./quickstart.sh --reset` | stop and delete all data |
| `docker compose logs -f server` | follow the server log |

**Without Docker.** Requirements: PostgreSQL 16, Python 3.12+ and [uv](https://docs.astral.sh/uv/).

```bash
cd attestyx/server
cp .env.example .env        # set every value; see Configuration
docker compose up -d        # or point ATTESTYX_DATABASE_URL at your own PostgreSQL
uv sync
uv run python scripts/download_models.py
./run.sh                    # http://127.0.0.1:8800
uv run --env-file .env python scripts/load_demo.py   # optional: demo sessions (uses ATTESTYX_ENROLL_TOKEN)
```

The dashboard listens on `127.0.0.1:8800` only. To let laptops reach it, put it behind a reverse proxy with TLS
(nginx, Caddy, a cloud load balancer) and set `ATTESTYX_SECURE_COOKIES=1`. Without the models, Attestyx still runs on
rules and trails alone; each model layer switches itself off when its files are missing.

### 2. Laptops

Download the `attestyx` collector for your platform from
[GitHub Releases](https://github.com/Liceron/attestyx/releases): Linux (x86_64, ARM64), macOS (Intel, Apple Silicon)
or Windows. Verify it with `SHA256SUMS`; step-by-step commands are in
[`collector/README.md`](collector/README.md#install). To build it yourself instead, run `cargo build --release` in
`collector/` with a Rust toolchain.

```bash
attestyx enroll --server https://attestyx.example.com --token <ATTESTYX_ENROLL_TOKEN>   # once per laptop
attestyx daemon                             # proxy + session reader + sync (run it as a service)
attestyx wrap claude                        # or: wrap codex / gemini / antigravity / …
```

- `attestyx agents` lists the supported agents and what is installed.
- `attestyx status` shows the server connection and what is waiting to be sent.
- To enforce routing company-wide, set the same values through each agent's managed settings. The session reader
  still flags anyone who bypasses the proxy.

## Configuration

Server settings live in `server/.env` (see `.env.example`).

| Variable | Required | Default | Purpose |
|---|---|---|---|
| `POSTGRES_PASSWORD` | ✅ | | database password (also used by `docker-compose.yml`) |
| `ATTESTYX_ADMIN_PASSWORD` | ✅ | | dashboard sign-in |
| `ATTESTYX_SESSION_SECRET` | ✅ | | signs dashboard sessions (32+ random bytes) |
| `ATTESTYX_ENROLL_TOKEN` | ✅ | | token laptops use to enrol |
| `ATTESTYX_PORT` | | `8800` | dashboard and API port |
| `ATTESTYX_DATABASE_URL` | | | full PostgreSQL URL (overrides host / port) |
| `ATTESTYX_DB_HOST`, `ATTESTYX_DB_PORT` | | `127.0.0.1`, `55432` | database location |
| `ATTESTYX_SECURE_COOKIES` | | off | set to `1` when served over HTTPS |
| `ATTESTYX_STEP_MODEL` | | `models/current` | step model folder, or `off` |
| `ATTESTYX_INJECTION_MODEL` | | on | `off` disables the injection detector |
| `ATTESTYX_MODEL_CLUES` | | all | which model clues may raise severity (`off` = evidence only) |
| `ATTESTYX_MODEL_THREADS` | | `1` | CPU threads per model |
| `ATTESTYX_ASKED_SEND`, `_DISCARD`, `_TRANSFER`, `_DELETE` | | `low` | severity for actions the developer explicitly asked for |
| `ATTESTYX_ASKED_ACCESS` | | `medium` | severity for asked-for actions that change access (e.g. adding an SSH key) |

## Models

| Model | Role | Size | Licence |
|---|---|---|---|
| [**Attestyx Guard 32M**](https://huggingface.co/Liceron/attestyx-guard-32m) | scores each agent step for 8 risk types (secret access and exposure, data outbound, destructive, privilege and persistence, security evasion, remote code, injection) | 32M parameters, ONNX | Apache-2.0 |
| [Wolf Defender Edge → Small](https://huggingface.co/patronus-studio) | prompt-injection detector for tool output and fetched content | 80M / 141M, ONNX | Apache-2.0 |

- **Download:** `scripts/download_models.py` fetches each model at a pinned commit and verifies its SHA-256, so a
  changed upstream repository cannot be pulled in silently.
- **Runtime:** ONNX Runtime on CPU, no GPU, no external API calls. Scores are cached per piece of text, so
  re-scoring is cheap.

## Privacy and security

- **Self-hosted.** Conversations stay on your server; nothing is sent to a third party, and no LLM is called.
- **Credentials are redacted** by the collector before storage: authorization headers, API keys, cookies and
  `?key=` parameters.
- **Secrets are masked in the dashboard**, with an audited **Reveal**.
- **The database and server bind to localhost** by default. Laptops authenticate with per-device keys issued at
  enrolment.
- **Every admin action is in the audit log.**

The data Attestyx stores is sensitive by nature. Run it on a private network and restrict dashboard access. Report
vulnerabilities privately, as described in [SECURITY.md](SECURITY.md).

## Project layout

```
quickstart.sh              one-command start (Docker Compose)
docker-compose.yml         server + PostgreSQL
collector/                 laptop collector (Rust)
  src/                     proxy, session readers, policy, sync, setup helpers
server/
  app/
    main.py                API: enrolment, ingest, policy, dashboard API
    worker.py              background scoring of sessions
    risk.py                rules and turn building
    chains.py              case board: trails across steps and turns
    clues.py               model clues (MEDIUM at most)
    step_model.py          Attestyx Guard 32M runner (ONNX)
    injection_model.py     Wolf Defender runner (ONNX)
    guards.py, guardrail.py  secret and injection checks
    schema.sql             database schema
    static/                dashboard (HTML / JS / CSS)
  Dockerfile               server image (models baked in at build time)
  demo/sessions.json       demo sessions for a first look
  scripts/                 download_models.py, load_demo.py
  tests/                   unit and scenario tests
```

## Development

```bash
cd server && uv run pytest          # server tests (including the demo sessions' expected severities)
cd collector && cargo test          # collector tests
```

Both suites run on every push and pull request (`.github/workflows/ci.yml`). Pushing a tag `vX.Y.Z` builds the
collector for all platforms and publishes a release (`.github/workflows/release.yml`).

After changing a rule, bump `RULES_VERSION` in `server/app/risk.py`: the worker then re-scores every stored session
with the new rules.

## Limitations

- **Covert sabotage hidden inside long, legitimate work** (where no single step looks risky) is hard to detect, for
  Attestyx and for current monitors in general.
- **System-administration-heavy work** (firewalls, credentials, services) produces more alerts than typical
  application development.
- **Live testing:** Claude Code, Codex and Antigravity are verified with real accounts; other agents are verified
  for routing.
- **Cloud-hosted agents** (Claude Code on the web, Codex cloud, Copilot coding agent) are not covered yet.

## Contributing

Issues and pull requests are welcome. Please include tests for new rules (`server/tests/`) and run both test suites
before opening a pull request.

## Licence

Apache-2.0, see [LICENSE](LICENSE). Third-party models and data are credited in [NOTICE](NOTICE).
