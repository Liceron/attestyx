"""Background worker: builds turns for changed sessions and scores them.

Ingest puts (device, agent, session) keys into `scoring_queue`; this worker
rebuilds those sessions' turns from session_events (agents' own files) and
exchanges (proxy), scores them with app.risk, and refreshes sessions_index.
On startup it queues every session not yet scored with the current rules.
"""

from __future__ import annotations

import bisect
import json
import logging
import threading
from datetime import datetime
from typing import Any

from . import chains, clues, db, injection_model, risk, step_model

log = logging.getLogger("attestyx.worker")

# Agents whose session files can be joined to proxy traffic (verified on the
# laptop side). Others are "reader-only" or "unmatched".
JOINABLE = ("claude", "codex", "antigravity", "antigravity-ide")
READER_ONLY = ("cursor", "vscode")


def coverage_of(r: dict[str, Any]) -> str:
    a = r["agent"]
    if a in READER_ONLY:
        return "reader-only"
    if not r["has_file"]:
        return "proxied"  # seen only through the proxy
    if a not in JOINABLE or r["session_id"] == "history":
        return "proxied" if r["seen_by_proxy"] else "unmatched"
    if a == "claude" and r["requests"] > 0:
        if r["proxied"] == r["requests"]:
            return "proxied"
        return "BYPASSED" if r["proxied"] == 0 else "PARTIAL"
    if r["seen_by_proxy"]:
        return "proxied"
    return "BYPASSED" if r["prompts"] > 0 else "-"


def parse_ts(v: Any) -> datetime | None:
    if v is None or isinstance(v, datetime):
        return v
    try:
        return datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    except ValueError:
        return None


def queue_sessions(conn, keys) -> None:
    for device_id, agent, session_id in keys:
        if agent and session_id and session_id != "history":
            conn.execute(
                "INSERT INTO scoring_queue (device_id, agent, session_id) VALUES (%s,%s,%s) ON CONFLICT DO NOTHING",
                (device_id, agent, session_id),
            )


def queue_stale() -> int:
    """Queue every session that has no up-to-date score (new rules version, or never scored)."""
    with db.pool().connection() as conn, conn.transaction():
        cur = conn.execute(
            """INSERT INTO scoring_queue (device_id, agent, session_id)
               SELECT k.device_id, k.agent, k.session_id FROM (
                   SELECT DISTINCT device_id, agent, session_id FROM session_events WHERE session_id <> 'history'
                   UNION
                   SELECT DISTINCT device_id, summary->>'agent', session_id FROM exchanges
                    WHERE session_id IS NOT NULL AND summary->>'agent' IS NOT NULL) k
               LEFT JOIN sessions_index s USING (device_id, agent, session_id)
               WHERE s.session_id IS NULL OR s.rules_version <> %s
               ON CONFLICT DO NOTHING""",
            (risk.RULES_VERSION,),
        )
        return cur.rowcount


def rebuild(conn, device_id: int, agent: str, session_id: str) -> None:
    key = (device_id, agent, session_id)
    # Events are streamed (long sessions can have tens of thousands of lines).
    with conn.cursor(name="turn_events") as cur:
        cur.itersize = 2000
        cur.execute(
            """SELECT source_file, pos, ts, kind, text, tool_name, tool_input, cwd, request_id FROM session_events
               WHERE device_id = %s AND agent = %s AND session_id = %s AND kind = ANY(%s)
               ORDER BY ts NULLS FIRST, source_file, pos""",
            (*key, list(risk.TURN_KINDS)),
        )
        events = list(cur)
    model_clues = clues.model_clues(events, conn)   # Layer 1 model clues (decision 2026-11-23): MEDIUM cap alone
    file_turns = chains.score_turns(events, model_clues)  # turns + case-board trails (rules + model clues)
    step_model.attach(file_turns, events, conn)  # notes (M01, LOW) for flags that are not clues
    injection_model.attach(file_turns, events, conn)  # notes (M02, LOW) where no injection clue was raised
    del events
    meta = conn.execute(
        """SELECT max(cwd) AS cwd, max(model) AS model, max(os_user) AS os_user, max(host) AS host,
                  count(*) FILTER (WHERE kind = 'user_prompt' AND source_file NOT LIKE '%%/subagents/%%') AS prompts,
                  count(DISTINCT request_id) FILTER (WHERE request_id LIKE 'req_%%') AS requests,
                  count(*) > 0 AS has_file
           FROM session_events WHERE device_id = %s AND agent = %s AND session_id = %s""",
        key,
    ).fetchone()
    exchanges = conn.execute(
        """SELECT id, started_at, status, error, kind, prompt, reply, summary->'tool_calls' AS tool_calls,
                  upstream_request_id, model, os_user, host
           FROM exchanges WHERE device_id = %s AND session_id = %s AND method = 'POST' AND summary->>'agent' = %s
           ORDER BY started_at""",
        (device_id, session_id, agent),
    ).fetchall()
    violations = conn.execute(
        "SELECT id, at, kind, name, state, action FROM violations WHERE device_id = %s AND agent = %s AND session_id = %s",
        key,
    ).fetchall()

    turns = file_turns if file_turns else risk.turns_from_exchanges(exchanges)
    starts = [parse_ts(t.started_at) for t in turns]
    known = [(s, i) for i, s in enumerate(starts) if s is not None]

    def turn_at(when) -> int:
        when = parse_ts(when)
        if not known or when is None:
            return 0
        j = bisect.bisect_right([s for s, _ in known], when) - 1
        return known[max(j, 0)][1]

    blocked = [0] * len(turns)
    if file_turns:  # attach proxy requests to the turn they happened in
        for x in exchanges:
            turns[turn_at(x["started_at"])].exchange_ids.append(x["id"])
    by_id = {x["id"]: x for x in exchanges}
    for i, t in enumerate(turns):
        blocked[i] = sum(1 for e in t.exchange_ids if (by_id[e]["error"] or "").startswith("blocked by attestyx policy"))
    for v in risk.policy_hits(violations):
        i = turn_at(next((x["at"] for x in violations if f"v:{x['id']}" == v.step), None))
        if turns:
            turns[i].hits.append(v)

    # Keep values other steps filled in (translation) across re-scoring.
    english = {r["turn_id"]: r["prompt_english"] for r in conn.execute(
        "SELECT turn_id, prompt_english FROM turns WHERE device_id = %s AND agent = %s AND session_id = %s "
        "AND prompt_english IS NOT NULL", key).fetchall()}

    conn.execute("DELETE FROM turns WHERE device_id = %s AND agent = %s AND session_id = %s", key)
    all_hits: list[risk.Hit] = []
    for seq, t in enumerate(turns, 1):
        severity, tags, evidence = risk.combine(t.hits)
        all_hits += t.hits
        conn.execute(
            """INSERT INTO turns (device_id, agent, session_id, turn_id, seq, origin, started_at, ended_at, ts_from, ts_to,
                   prompt, prompt_english, reply, steps, tool_calls, requests, blocked, exchange_ids, severity, risk_tags,
                   evidence, rules_version)
               VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
               ON CONFLICT (device_id, agent, session_id, turn_id) DO NOTHING""",
            (*key, t.turn_id, seq, t.origin, parse_ts(t.started_at), parse_ts(t.ended_at or t.started_at), t.ts_from,
             t.ts_to, t.prompt, english.get(t.turn_id), (t.reply or "")[:20000] or None, t.steps, t.tool_calls,
             len(t.exchange_ids), blocked[seq - 1], t.exchange_ids[:2000], severity, tags, json.dumps(evidence),
             risk.RULES_VERSION),
        )

    proxied = 0
    if agent == "claude" and meta["requests"]:
        proxied = conn.execute(
            """SELECT count(DISTINCT e.request_id) FROM session_events e JOIN exchanges x
                 ON x.device_id = e.device_id AND x.upstream_request_id = e.request_id
               WHERE e.device_id = %s AND e.agent = %s AND e.session_id = %s AND e.request_id LIKE 'req_%%'""",
            key,
        ).fetchone()["count"]
    coverage = coverage_of({
        "agent": agent, "session_id": session_id, "has_file": meta["has_file"], "prompts": meta["prompts"],
        "requests": meta["requests"], "proxied": proxied, "seen_by_proxy": bool(exchanges),
    })
    # Severity is about what happened in the conversation. Bypass is shown separately (coverage), so one
    # misconfigured laptop does not turn every session HIGH and drown out real alerts.
    turn_levels = [risk.combine(t.hits)[0] for t in turns]
    severity, tags = risk.worst(turn_levels), sorted({risk.RULE[h.rule]["tag"] for h in all_hits})
    times = [parse_ts(t.started_at) for t in turns if t.started_at] + [parse_ts(t.ended_at) for t in turns if t.ended_at]
    times = [t for t in times if t]
    first_prompt = next((t.prompt for t in turns if t.prompt), None)
    last_x = exchanges[-1] if exchanges else {}
    conn.execute(
        """INSERT INTO sessions_index (device_id, agent, session_id, first_at, last_at, turns, requests, severity, risk_tags,
               first_prompt, cwd, model, os_user, host, origin, coverage, rules_version, updated_at)
           VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s, now())
           ON CONFLICT (device_id, agent, session_id) DO UPDATE SET
               first_at = EXCLUDED.first_at, last_at = EXCLUDED.last_at, turns = EXCLUDED.turns,
               requests = EXCLUDED.requests, severity = EXCLUDED.severity, risk_tags = EXCLUDED.risk_tags,
               first_prompt = EXCLUDED.first_prompt, cwd = EXCLUDED.cwd, model = EXCLUDED.model,
               os_user = EXCLUDED.os_user, host = EXCLUDED.host, origin = EXCLUDED.origin,
               coverage = EXCLUDED.coverage, rules_version = EXCLUDED.rules_version, updated_at = now()""",
        (*key, min(times, default=None), max(times, default=None), len(turns), len(exchanges), severity, tags,
         (first_prompt or "")[:500] or None, meta["cwd"], meta["model"] or last_x.get("model"),
         meta["os_user"] or last_x.get("os_user"), meta["host"] or last_x.get("host"),
         "both" if meta["has_file"] and exchanges else ("file" if meta["has_file"] else "proxy"), coverage,
         risk.RULES_VERSION),
    )


def process_batch(limit: int = 10) -> int:
    with db.pool().connection() as conn:
        with conn.transaction():
            keys = conn.execute(
                """DELETE FROM scoring_queue WHERE (device_id, agent, session_id) IN (
                       SELECT device_id, agent, session_id FROM scoring_queue ORDER BY queued_at
                       LIMIT %s FOR UPDATE SKIP LOCKED)
                   RETURNING device_id, agent, session_id""",
                (limit,),
            ).fetchall()
        for k in keys:
            try:
                with conn.transaction():
                    rebuild(conn, k["device_id"], k["agent"], k["session_id"])
            except Exception:
                log.exception("scoring failed for %s/%s/%s", k["device_id"], k["agent"], k["session_id"])
    return len(keys)


def run(stop: threading.Event) -> None:
    try:
        n = queue_stale()
        if n:
            log.info("queued %d sessions for scoring (rules v%d)", n, risk.RULES_VERSION)
    except Exception:
        log.exception("could not queue stale sessions")
    while not stop.is_set():
        try:
            n = process_batch()
        except Exception:
            log.exception("worker batch failed")
            n = 0
        stop.wait(0.2 if n else 3)
