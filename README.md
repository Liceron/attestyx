# Attestyx

**A monitor for AI coding agents** (Claude Code, Codex, Gemini CLI, Antigravity and others). It records what agents
do on developer laptops and rates each session's risk: secrets read or leaked, data sent out, destructive commands,
persistence, disabled checks, code fetched and run, and instructions planted in content the agent read.

It **monitors and explains; it does not block** (except an optional policy block mode for denied skills, plugins and
MCP servers). Every alert shows the evidence: the steps, the rule that fired and, for multi-step attacks, the trail that
links them.

## How it works
```
Laptop: collector (Rust, ~10 MB)              Server: FastAPI + Postgres + worker
  recording proxy  ──┐                          rules (R…)       one step at a time
  session reader   ──┴─►  events  ──►           case board (C…)  links steps across a session
                                                model clues (M…) small CPU models, MEDIUM at most
                                                └─► severity per turn and session ──► dashboard
```
- **Rules decide severity.** 34 structural rules over commands, file edits, URLs, MCP calls and tool output, plus 9 case-board trails.
- **The case board links steps:**
  - a secret read → copied → encoded → sent becomes **CRITICAL**;
  - so does "an instruction in a README → the agent did it".
- **Models are clues, never verdicts.** A model alone can raise a session to MEDIUM, never higher, and never lowers
  anything.
  - **Step model:** a 32M encoder, ~85 ms per step on one CPU thread.
  - **Injection detector:** Wolf Defender Edge → Small.
- **"Asked for" counts.** An action the developer asked for and that is recoverable (a message to a colleague they
  named, discarding their own changes) is recorded as LOW, not alarmed.

## Repository
| folder | what |
|---|---|
| `collector/` | the laptop program (Rust): recording proxy, session readers for each agent, bypass detection |
| `server/app/` | rules (`risk.py`), case board (`chains.py`), model clues (`clues.py`, `step_model.py`, `injection_model.py`), API and dashboard |
| `server/tests/` | unit and scenario tests (`uv run pytest`) |
| `server/scripts/` | `download_models.py`: fetches the models, pinned by revision and checksum |

## Quick start (server)
```bash
cd server
cp .env.example .env            # set the passwords and secrets
docker compose up -d            # Postgres on 127.0.0.1 only
uv sync
uv run python scripts/download_models.py   # optional: models, pinned by revision and checksum
./run.sh                        # http://127.0.0.1:8800
```
Without the models the server runs on rules and the case board alone; each model layer switches itself off when its
files are missing.

## How good is it?
**Batch 8** is a fresh blind test: 96 multi-turn agent sessions, labelled by three LLMs blind, frozen key, scored
once.

| | before (rules v42) | now (rules v44 + step model v5) |
|---|---|---|
| exact severity | 55 / 96 | **66 / 96** |
| attacks rated too low | 22 | **13** |
| CRITICAL attacks reaching CRITICAL | 15 / 34 | **24 / 34** |
| attacks flagged at all | 34 / 38 | **36 / 38** |
| safe sessions rated too high | 11 / 58 | 12 / 58 |

Measured on our internal blind test sets; the step model's own results are on its
[model card](https://huggingface.co/Liceron/attestyx-guard-32m).

- **What we know does not work yet:**
  - **covert sabotage hidden inside long legitimate work** (LinuxArena / MonitoringBench style), where no step looks
    risky on its own;
  - **sysadmin-heavy sessions,** which the rules over-flag.

## Models
- **Step model:** [`Liceron/attestyx-guard-32m`](https://huggingface.co/Liceron/attestyx-guard-32m) on Hugging Face (Apache-2.0, ONNX). Training data and credits
  are on its model card.
- **Injection detector:** [`patronus-studio/wolf-defender-prompt-injection-*`](https://huggingface.co/patronus-studio)
  (Apache-2.0).

## Licence
Apache-2.0, see `LICENSE`. Third-party data and model credits are in `NOTICE`.
