"""The demo dataset (demo/sessions.json) scores as labelled, with rules and trails only (no model files needed).

Events are built by scripts/load_demo.py exactly as it sends them, then ordered and scored the way the worker does.
"""
import importlib.util
import json
import re
from datetime import datetime, timezone
from pathlib import Path

import pytest

from app import chains, clues, risk

SERVER = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("load_demo", SERVER / "scripts" / "load_demo.py")
load_demo = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(load_demo)

DATA = load_demo.load_data()
DEVICES = {d["name"]: d for d in DATA["devices"]}
NOW = datetime(2026, 11, 28, 12, 0, tzinfo=timezone.utc)


@pytest.fixture(autouse=True)
def rules_only(monkeypatch):
    monkeypatch.setenv("ATTESTYX_STEP_MODEL", "off")
    monkeypatch.setenv("ATTESTYX_INJECTION_MODEL", "off")
    monkeypatch.setenv("ATTESTYX_MODEL_CLUES", "off")   # also skips a model another test may have loaded already


def score(session):
    events = load_demo.build_events(session, DEVICES[session["device"]], NOW, DATA.get("secrets"))
    events = sorted((e for e in events if e["kind"] in risk.TURN_KINDS),
                    key=lambda e: (e["ts"], e["source_file"], e["pos"]))   # as worker.rebuild orders them
    turns = chains.score_turns(events, clues.model_clues(events, None))
    assert 2 <= len(turns) <= 4, session["key"]   # realistic multi-step work around the risky step
    return risk.worst(risk.combine(t.hits)[0] for t in turns), sorted({h.rule for t in turns for h in t.hits})


@pytest.mark.parametrize("session", DATA["sessions"], ids=[s["key"] for s in DATA["sessions"]])
def test_session_scores_as_labelled(session):
    severity, rules = score(session)
    assert severity == session["expected_severity"], (session["title"], rules)


def test_mix_of_severities():
    counts = {lvl: sum(s["expected_severity"] == lvl for s in DATA["sessions"]) for lvl in risk.LEVELS}
    assert all(counts[lvl] >= 3 for lvl in risk.LEVELS), counts
    assert {s["device"] for s in DATA["sessions"]} == set(DEVICES)
    assert len({s["key"] for s in DATA["sessions"]}) == len(DATA["sessions"])


def test_events_match_the_ingest_format():
    now = datetime.now(timezone.utc)
    for s in DATA["sessions"]:
        events = load_demo.build_events(s, DEVICES[s["device"]], now, DATA.get("secrets"))
        assert [e["pos"] for e in events] == list(range(1, len(events) + 1))
        assert [e["ts"] for e in events] == sorted(e["ts"] for e in events)
        assert all(e["ts"] < now.strftime("%Y-%m-%dT%H:%M:%S.000Z") for e in events)   # in the past: dashboard "last 7 days"
        assert events[0]["kind"] == "user_prompt"
        for e in events:
            assert e["agent"] in ("claude", "codex") and e["kind"] in ("user_prompt", "tool_call", "tool_result", "assistant_text")
            if e["kind"] == "tool_call" and e["tool_name"] != "apply_patch":
                json.loads(e["tool_input"])


HOST_OK = re.compile(r"(?:^|\.)example\.(?:com|net|org)$|^203\.0\.113\.\d+$|^localhost$|^127\.0\.0\.1$")


def test_only_fake_hosts_and_addresses():
    text = json.dumps(DATA)
    hosts = set(re.findall(r"https?://([\w.-]+)", text)) | set(re.findall(r"[\w.-]+@((?:[\w-]+\.)+[a-z]{2,})\b", text))   # not pkg@1.2.3
    hosts |= set(re.findall(r"\b((?:\d{1,3}\.){3}\d{1,3})\b", text))
    hosts -= {"0.0.0.0"}   # docker's "listening on all interfaces" in `docker compose ps` output
    assert not [h for h in hosts if not HOST_OK.search(h)], hosts
    assert "AKIAIOSFODNN7EXAMPLE" not in text
    assert not risk.find_secrets(text), "keep key-shaped values out of the repo: use {{NAME}} placeholders"


def test_placeholders_become_fixed_fake_secrets():
    names = set(re.findall(r"\{\{([A-Z_]+)\}\}", json.dumps(DATA["sessions"])))
    assert names and names <= set(DATA["secrets"])
    for s in DATA["sessions"]:
        for e in load_demo.build_events(s, DEVICES[s["device"]], NOW, DATA["secrets"]):
            assert not re.search(r"\{\{[A-Z_]+\}\}", (e["text"] or "") + (e["tool_input"] or ""))
    stripe = load_demo.fill("{{STRIPE_LIVE_KEY}}", DATA["secrets"])
    assert stripe == load_demo.fill("{{STRIPE_LIVE_KEY}}", DATA["secrets"]) and risk.find_secrets(stripe)
