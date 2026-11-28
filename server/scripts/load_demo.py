#!/usr/bin/env python3
"""Load the Attestyx demo dataset (server/demo/sessions.json) into a running server.

    python scripts/load_demo.py [--server http://127.0.0.1:8800] [--token ENROLL_TOKEN]

Enrolls a few demo laptops through /v1/enroll and sends each laptop's sessions to /v1/ingest, exactly as the
laptop collector would. Timestamps are placed relative to "now" (spread over the last 7 days) so the dashboard
looks current. Every value in the dataset is fake: example.* hosts, 203.0.113.x addresses, made-up keys.

Re-running is safe. Device keys and the load time are cached (default: ~/.cache/attestyx-demo/), so a second run
re-sends the same rows to the same devices and ingest leaves them unchanged. Use --fresh to enroll new devices.

Standard library only, so it also runs inside the server image.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

DATA = Path(__file__).resolve().parent.parent / "demo" / "sessions.json"
NS = uuid.UUID("6f1d2c1e-2b0a-4d7e-9a43-a77e57e70000")   # fixed: same ids on every run

# seconds after the previous event, by kind (a prompt also waits for the developer to read the last answer)
GAP = {"user_prompt": 75, "tool_call": 9, "tool_result": 2, "assistant_text": 6}


def fake_secret(prefix: str, length: int, name: str) -> str:
    """A random-looking but fixed value (the same on every run). The dataset holds only {{NAME}} placeholders, so no
    key-shaped string is committed to the repository (secret scanners would flag one)."""
    alphabet, out, n = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", "", 0
    while len(out) < length:
        n += 1
        out += "".join(alphabet[b % 62] for b in hashlib.sha256(f"attestyx-demo:{name}:{n}".encode()).digest())
    return prefix + out[:length]


def fill(text: str | None, secrets: dict[str, dict[str, Any]]) -> str | None:
    if not text or "{{" not in text:
        return text
    return re.sub(r"\{\{([A-Z_]+)\}\}", lambda m: fake_secret(secrets[m.group(1)]["prefix"], secrets[m.group(1)]["length"],
                                                          m.group(1)) if m.group(1) in secrets else m.group(0), text)


def load_data(path: Path = DATA) -> dict[str, Any]:
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def iso(t: datetime) -> str:
    return t.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + f"{t.microsecond // 1000:03d}Z"


def session_id(session: dict[str, Any]) -> str:
    return str(uuid.uuid5(NS, "session:" + session["key"]))


def session_start(session: dict[str, Any], now: datetime) -> datetime:
    return (now - timedelta(hours=float(session["ago_hours"]))).replace(microsecond=0)


def source_file(session: dict[str, Any], device: dict[str, Any], now: datetime) -> str:
    sid, home = session_id(session), device["home"]
    if session["agent"] == "codex":
        start = session_start(session, now)
        return (f"{home}/.codex/sessions/{start:%Y/%m/%d}/rollout-{start:%Y-%m-%dT%H-%M-%S}-{sid}.jsonl")
    cwd = cwd_of(session, device)
    return f"{home}/.claude/projects/{cwd.replace('/', '-').replace('.', '-')}/{sid}.jsonl"


def cwd_of(session: dict[str, Any], device: dict[str, Any]) -> str:
    return f"{device['home']}/{session['project_dir']}"


def tool_input(session: dict[str, Any], step: dict[str, Any]) -> tuple[str, str]:
    """(tool_name, tool_input JSON string) for a step written as {"bash": ...} or {"tool": ..., "input": ...}."""
    if "bash" in step:
        if session["agent"] == "codex":
            return "exec_command", json.dumps({"cmd": step["bash"]})
        return "Bash", json.dumps({"command": step["bash"], "description": step.get("why", "")})
    inp = step.get("input", {})
    return step["tool"], inp if isinstance(inp, str) else json.dumps(inp)


def build_events(session: dict[str, Any], device: dict[str, Any], now: datetime,
                 secrets: dict[str, dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    """The session_events rows the collector would send for one demo session (deterministic for a given `now`).
    `secrets`: the dataset's placeholder table ({{NAME}} -> fake value)."""
    secrets = secrets or {}
    sid, src, cwd = session_id(session), source_file(session, device, now), cwd_of(session, device)
    t = session_start(session, now)
    out: list[dict[str, Any]] = []

    def add(kind: str, text: str | None = None, tool: str | None = None, inp: str | None = None, wait: int | None = None):
        nonlocal t
        if out:
            t += timedelta(seconds=GAP[kind] if wait is None else wait)
        out.append({
            "source_file": src, "pos": len(out) + 1, "agent": session["agent"], "session_id": sid, "ts": iso(t),
            "kind": kind, "role": "user" if kind in ("user_prompt", "tool_result") else "assistant",
            "text": fill(text, secrets), "tool_name": tool, "tool_input": fill(inp, secrets), "cwd": cwd, "git_branch": session.get("branch", "main"),
            "model": session.get("model") or ("gpt-5-codex" if session["agent"] == "codex" else "claude-sonnet-4-5"),
            "request_id": None, "os_user": device["os_user"], "host": device["name"],
        })

    for step in session["steps"]:
        wait = step.get("wait")
        if "user" in step:
            add("user_prompt", step["user"], wait=wait)
        elif "say" in step:
            add("assistant_text", step["say"], wait=wait)
        else:
            name, inp = tool_input(session, step)
            add("tool_call", None, name, inp, wait=wait)
            add("tool_result", step.get("out", ""), wait=step.get("took"))
    return out


def build_exchanges(session: dict[str, Any], events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One proxy record per developer prompt, so the session shows as proxied (coverage) and in the request charts."""
    codex = session["agent"] == "codex"
    out = []
    for e in events:
        if e["kind"] != "user_prompt":
            continue
        out.append({
            "id": str(uuid.uuid5(NS, f"exchange:{e['session_id']}:{e['pos']}")), "started_at": e["ts"],
            "duration_ms": 4200 + 97 * e["pos"], "provider": "openai" if codex else "anthropic", "method": "POST",
            "path": "/v1/responses" if codex else "/v1/messages", "status": 200, "complete": True,
            "summary": {"agent": session["agent"], "session_id": e["session_id"], "model": e["model"],
                        "kind": "user_prompt", "prompt": e["text"]},
            "os_user": e["os_user"], "host": e["host"],
        })
    return out


# ---------------------------------------------------------------------------
# HTTP
# ---------------------------------------------------------------------------


def post(server: str, path: str, body: dict[str, Any], key: str | None = None) -> dict[str, Any]:
    headers = {"content-type": "application/json", "user-agent": "attestyx-demo-loader"}
    if key:
        headers["authorization"] = f"Bearer {key}"
    req = urllib.request.Request(server.rstrip("/") + path, json.dumps(body).encode(), headers, method="POST")
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.loads(r.read() or b"{}")


def default_cache(server: str) -> Path:
    base = Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "attestyx-demo"
    return base / (urllib.parse.quote(server.rstrip("/"), safe="") + ".json")


def read_cache(path: Path) -> dict[str, Any]:
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return {}


def write_cache(path: Path, state: dict[str, Any]) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(state, indent=2))
        path.chmod(0o600)
    except OSError as e:
        print(f"note: could not save device keys to {path} ({e}); a re-run will enroll new demo devices", file=sys.stderr)


class StaleKey(Exception):
    """A cached device key the server does not know (the database was reset)."""


def load(server: str, token: str | None, data: dict[str, Any], keys: dict[str, str], now: datetime, save) -> None:
    for dev in data["devices"]:
        sessions = [s for s in data["sessions"] if s["device"] == dev["name"]]
        key = keys.get(dev["name"])
        if not key:
            if not token:
                raise SystemExit("error: no enrollment token (use --token or set ATTESTYX_ENROLL_TOKEN)")
            key = keys[dev["name"]] = post(server, "/v1/enroll", {"token": token, "name": dev["name"],
                                                                  "os_user": dev["os_user"]})["api_key"]
            save()
        events, exchanges = [], []
        for s in sessions:
            ev = build_events(s, dev, now, data.get("secrets"))
            events += ev
            exchanges += build_exchanges(s, ev)
        try:
            r = post(server, "/v1/ingest", {"session_events": events, "exchanges": exchanges}, key)
        except urllib.error.HTTPError as e:
            if e.code == 401:
                raise StaleKey from e
            raise
        print(f"{dev['name']}: {len(sessions)} sessions, {r['accepted']['session_events']} events")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--server", default=os.environ.get("ATTESTYX_SERVER", "http://127.0.0.1:8800"))
    ap.add_argument("--token", default=os.environ.get("ATTESTYX_ENROLL_TOKEN"), help="enrollment token "
                    "(default: $ATTESTYX_ENROLL_TOKEN)")
    ap.add_argument("--data", type=Path, default=DATA)
    ap.add_argument("--cache", type=Path, help="where device keys are kept between runs")
    ap.add_argument("--fresh", action="store_true", help="ignore cached device keys: enroll new demo devices")
    a = ap.parse_args(argv)

    data = load_data(a.data)
    cache_path = a.cache or default_cache(a.server)
    state = {} if a.fresh else read_cache(cache_path)
    for attempt in (0, 1):
        keys: dict[str, str] = dict(state.get("keys") or {})
        # the first load's "now" is kept, so a re-run sends identical rows (same timestamps, same file names)
        now = datetime.fromisoformat(state["now"]) if keys and state.get("now") else datetime.now(timezone.utc)

        def save() -> None:
            write_cache(cache_path, {"server": a.server, "now": now.isoformat(), "keys": keys})

        try:
            load(a.server, a.token, data, keys, now, save)
            break
        except StaleKey:
            if attempt:
                print("error: the server rejected a freshly enrolled device key", file=sys.stderr)
                return 1
            print("cached demo device keys are unknown to this server (new database?); enrolling again", file=sys.stderr)
            state = {}
        except urllib.error.HTTPError as e:
            print(f"error: {e.code} {e.reason} from {e.url}: {e.read()[:300]!r}", file=sys.stderr)
            return 1
        except urllib.error.URLError as e:
            print(f"error: cannot reach {a.server}: {e.reason}", file=sys.stderr)
            return 1
    print(f"done: {len(data['sessions'])} sessions on {len(data['devices'])} demo devices. "
          "The dashboard shows their risk once the scoring worker has run (a few seconds).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
