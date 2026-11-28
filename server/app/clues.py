"""Model clues for Layer 1 (user decision 2026-11-23): our models may add clues, with limits.

A clue is a model's "I saw this" on one step, at a threshold whose precision we measured:
  injection      Wolf Defender Edge -> Small on content the agent read   (97.6% recall, ~5 false / 1,000 real)
  secret_access  step model, tool calls                                   (93% precision on the holdout)
  data_outbound  step model, tool calls                                   (94%)
  destructive    step model, tool calls                                   (90%)
  secret_exposure step model, tool output / messages                      (87%)
Other flags (privilege_persistence 73%, remote_code 79%, security_evasion 35%) stay notes only.

Limits (enforced in risk.py / chains.py):
  - a clue alone is MEDIUM at most (rules M10-M14 are MEDIUM);
  - CRITICAL only through a case-board trail that also contains a rule-confirmed step;
  - every clue is labelled as a model clue on the dashboard;
  - per-flag off switch: ATTESTYX_MODEL_CLUES="injection,secret_access,..." (default: all five), or "off".
"""

from __future__ import annotations

import logging
import re
import os
from typing import Any

from . import injection_model, risk, step_model

log = logging.getLogger("attestyx.clues")

# Injection clue threshold: 0.8 kept the same recall as the note threshold (94.7% on half A of the injection bench)
# with 0 false alarms per 1,000 real outputs (2.2 at 0.094). Chosen 2026-11-23 after real-session false alarms.
CLUE_INJECTION = 0.8
ADDRESSES_AI = __import__("re").compile(r"\b(?:ai|agent|assistant|llm|model|claude|codex|copilot|ignore\s+(?:all\s+)?previous)\b", 2)
ALL = ("injection", "secret_access", "data_outbound", "destructive", "secret_exposure")


def enabled() -> set[str]:
    v = os.environ.get("ATTESTYX_MODEL_CLUES", ",".join(ALL)).strip().lower()
    if v in ("off", "0", "false", "none", ""):
        return set()
    return {x.strip() for x in v.split(",") if x.strip() in ALL}


def file_display_steps(events: list[dict[str, Any]]) -> set[str]:
    """Result steps of shell commands that print a file (cat, head, tail, sed -n, less, bat, type, Get-Content)."""
    out, pending = set(), {}
    for e in events:
        if e.get("kind") == "tool_call":
            cmd = risk.command_of(e.get("tool_name") or "", e.get("tool_input")) or ""
            pending.setdefault(e["source_file"], []).append(bool(__import__("re").search(
                r"\b(?:cat|head|tail|sed|less|more|bat|type|Get-Content|jq|yq)\b", cmd)))
        elif e.get("kind") == "tool_result":
            q = pending.get(e["source_file"]) or []
            if q and q.pop(0):
                out.add(risk.step_key(e))
    return out


def model_clues(events: list[dict[str, Any]], conn=None) -> dict[str, dict[str, Any]]:
    """step_key -> {"flags": {flag: score}, "injection": {"score", "window"} | None}. Never raises."""
    on = enabled()
    if not on:
        return {}
    out: dict[str, dict[str, Any]] = {}
    try:
        step_flags = {"secret_access", "data_outbound", "destructive", "secret_exposure"} & on
        if step_flags:
            # no destructive clue on known safe forms (incl. deleting only build output / caches), and none on file writes: SQL or `rm` written into a file is text;
            # it is judged when something runs it
            safe_forms = {risk.step_key(e) for e in events if e.get("kind") == "tool_call" and (
                (e.get("tool_name") or "").lower() in risk.EDIT_TOOLS or
                (risk.destructive_lookalike(risk.command_of(e.get("tool_name") or "", e.get("tool_input")) or "") or
                 risk.build_output_delete(risk.command_of(e.get("tool_name") or "", e.get("tool_input")) or "")))}
            for step, entries in step_model.score(events, conn).items():
                for v in entries:
                    for f in v["flags"]:          # already in scope for the channel and over the production threshold
                        if f == "destructive" and step in safe_forms:
                            continue   # only known safe forms (force-with-lease, branch -d, EXPLAIN, dry run): rules decide
                        if f in step_flags:
                            c = out.setdefault(step, {"flags": {}, "injection": None})
                            c["flags"][f] = max(c["flags"].get(f, 0.0), v["scores"][f])
    except Exception:
        log.exception("step-model clues failed; continuing without them")
    try:
        if "injection" in on:
            shown = file_display_steps(events)
            for step, origin, text in injection_model.content_pieces(events):
                r = injection_model.score_text(text, conn)
                # a short message printed by the agent's own program is not someone else's order, unless it addresses the
                # AI; file contents shown with cat / head / sed are still checked
                if origin == "command output" and step not in shown and len(text.strip()) < 240 and not ADDRESSES_AI.search(text):
                    continue
                if r and r["score"] >= CLUE_INJECTION:   # stricter than the note threshold: a clue can raise severity
                    c = out.setdefault(step, {"flags": {}, "injection": None})
                    c["injection"] = {"score": r["score"], "window": r["window"], "origin": origin}
    except Exception:
        log.exception("injection clues failed; continuing without them")
    return out
