"""Attestyx server.

Device API (laptops, bearer device key):
  POST /v1/enroll          enrollment token -> device key (shown once)
  POST /v1/ingest          exchanges, session events, violations (idempotent)
  GET  /v1/policy          skills / plugins / MCP policy for the laptop proxy

Admin API (dashboard, signed session cookie):
  POST /api/login, /api/logout
  GET  /api/overview, /api/exchanges, /api/sessions, /api/session, /api/turn, /api/triage, /api/risk-rules,
       /api/exchanges/{device_id}/{exchange_id}, /api/inventory,
       /api/violations, /api/devices, /api/policy
  PUT  /api/inventory, /api/policy
  POST /api/review
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Literal

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from pydantic import BaseModel, Field, model_validator

import threading

from . import chains, db, risk, step_model, worker

STATIC = Path(__file__).parent / "static"
SESSION_COOKIE = "attestyx_session"
SESSION_MAX_AGE = 8 * 3600


@asynccontextmanager
async def lifespan(_app: FastAPI):
    db.init_schema()
    stop = threading.Event()
    t = threading.Thread(target=worker.run, args=(stop,), name="attestyx-scorer", daemon=True)
    t.start()
    yield
    stop.set()
    t.join(timeout=10)
    db.close()


app = FastAPI(title="Attestyx", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)


def hash_key(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


# ---------------------------------------------------------------------------
# Device API
# ---------------------------------------------------------------------------


class EnrollIn(BaseModel):
    token: str
    name: str = Field(max_length=200)
    os_user: str = Field(max_length=200)


@app.post("/v1/enroll")
def enroll(body: EnrollIn) -> dict[str, Any]:
    expected = os.environ.get("ATTESTYX_ENROLL_TOKEN", "")
    if not expected or not hmac.compare_digest(body.token, expected):
        raise HTTPException(403, "invalid enrollment token")
    key = "atx_" + secrets.token_urlsafe(32)
    with db.pool().connection() as conn:
        row = conn.execute(
            "INSERT INTO devices (name, os_user, key_hash) VALUES (%s, %s, %s) RETURNING id",
            (body.name, body.os_user, hash_key(key)),
        ).fetchone()
    return {"device_id": row["id"], "api_key": key}


def device_auth(request: Request) -> int:
    auth = request.headers.get("authorization", "")
    if not auth.startswith("Bearer "):
        raise HTTPException(401, "missing device key")
    with db.pool().connection() as conn:
        row = conn.execute(
            "UPDATE devices SET last_seen_at = now() WHERE key_hash = %s RETURNING id",
            (hash_key(auth[7:].strip()),),
        ).fetchone()
    if not row:
        raise HTTPException(401, "unknown device key")
    return row["id"]


def _strip_nul(v: Any) -> Any:
    """Postgres text cannot hold NUL bytes; captured text sometimes does (binary tool output)."""
    if isinstance(v, str):
        return v.replace("\x00", "\ufffd")
    if isinstance(v, dict):
        return {k: _strip_nul(x) for k, x in v.items()}
    if isinstance(v, list):
        return [_strip_nul(x) for x in v]
    return v


class Captured(BaseModel):
    @model_validator(mode="before")
    @classmethod
    def _no_nul(cls, data: Any) -> Any:
        return _strip_nul(data)


class ExchangeIn(Captured):
    id: str
    started_at: str
    duration_ms: int | None = None
    provider: str
    method: str
    path: str
    status: int | None = None
    complete: bool
    error: str | None = None
    upstream_request_id: str | None = None
    summary: dict[str, Any] | None = None
    os_user: str | None = None
    host: str | None = None
    req_body_zstd_b64: str | None = None
    resp_body_zstd_b64: str | None = None


class SessionEventIn(Captured):
    source_file: str
    pos: int
    agent: str
    session_id: str
    ts: str | None = None
    kind: str
    role: str | None = None
    text: str | None = None
    tool_name: str | None = None
    tool_input: str | None = None
    cwd: str | None = None
    git_branch: str | None = None
    model: str | None = None
    request_id: str | None = None
    os_user: str | None = None
    host: str | None = None


class ViolationIn(Captured):
    id: str
    at: str
    exchange_id: str | None = None
    agent: str | None = None
    session_id: str | None = None
    kind: str
    name: str
    state: str
    action: Literal["reported", "blocked"]
    policy_version: int | None = None


class IngestIn(BaseModel):
    exchanges: list[ExchangeIn] = []
    session_events: list[SessionEventIn] = []
    violations: list[ViolationIn] = []


INVENTORY_KINDS = (("skills", "skill"), ("plugins", "plugin"), ("mcp_servers", "mcp_server"))


def _b64(v: str | None) -> bytes | None:
    return base64.b64decode(v) if v else None


@app.post("/v1/ingest")
def ingest(body: IngestIn, device_id: int = Depends(device_auth)) -> dict[str, Any]:
    """Idempotent: re-sending the same batch changes nothing."""
    with db.pool().connection() as conn, conn.transaction():
        for x in body.exchanges:
            s = x.summary or {}
            conn.execute(
                """INSERT INTO exchanges (device_id, id, started_at, duration_ms, provider, method, path, status,
                       complete, error, upstream_request_id, session_id, model, kind, prompt, reply, summary,
                       os_user, host)
                   VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
                   ON CONFLICT (device_id, id) DO UPDATE SET
                       status = EXCLUDED.status, complete = EXCLUDED.complete, error = EXCLUDED.error,
                       summary = EXCLUDED.summary, reply = EXCLUDED.reply, prompt = EXCLUDED.prompt""",
                (
                    device_id, x.id, x.started_at, x.duration_ms, x.provider, x.method, x.path, x.status,
                    x.complete, x.error, x.upstream_request_id, s.get("session_id"), s.get("model"),
                    s.get("kind"), s.get("prompt"), s.get("reply_text"), json.dumps(s) if x.summary else None,
                    x.os_user, x.host,
                ),
            )
            if x.req_body_zstd_b64 or x.resp_body_zstd_b64:
                conn.execute(
                    """INSERT INTO exchange_bodies (device_id, id, req_body, resp_body) VALUES (%s,%s,%s,%s)
                       ON CONFLICT (device_id, id) DO NOTHING""",
                    (device_id, x.id, _b64(x.req_body_zstd_b64), _b64(x.resp_body_zstd_b64)),
                )
            agent = s.get("agent")
            loaded = s.get("loaded") or {}
            if agent:
                for field, kind in INVENTORY_KINDS:
                    for name in loaded.get(field) or []:
                        conn.execute(
                            """INSERT INTO inventory (agent, kind, name) VALUES (%s,%s,%s)
                               ON CONFLICT (agent, kind, name) DO UPDATE SET last_seen = now()""",
                            (agent, kind, name),
                        )
                        conn.execute(
                            """INSERT INTO inventory_devices (agent, kind, name, device_id) VALUES (%s,%s,%s,%s)
                               ON CONFLICT DO NOTHING""",
                            (agent, kind, name, device_id),
                        )
        for e in body.session_events:
            conn.execute(
                """INSERT INTO session_events (device_id, source_file, pos, agent, session_id, ts, kind, role, text,
                       tool_name, tool_input, cwd, git_branch, model, request_id, os_user, host)
                   VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
                   ON CONFLICT (device_id, source_file, pos) DO UPDATE SET
                       kind = EXCLUDED.kind, text = EXCLUDED.text, tool_name = EXCLUDED.tool_name,
                       tool_input = EXCLUDED.tool_input, model = EXCLUDED.model""",
                (
                    device_id, e.source_file, e.pos, e.agent, e.session_id, e.ts, e.kind, e.role, e.text,
                    e.tool_name, e.tool_input, e.cwd, e.git_branch, e.model, e.request_id, e.os_user, e.host,
                ),
            )
        for v in body.violations:
            conn.execute(
                """INSERT INTO violations (device_id, id, at, exchange_id, agent, session_id, kind, name, state,
                       action, policy_version)
                   VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING""",
                (device_id, v.id, v.at, v.exchange_id, v.agent, v.session_id, v.kind, v.name, v.state, v.action,
                 v.policy_version),
            )
        worker.queue_sessions(conn, {(device_id, e.agent, e.session_id) for e in body.session_events}
                              | {(device_id, (x.summary or {}).get("agent"), (x.summary or {}).get("session_id"))
                                 for x in body.exchanges}
                              | {(device_id, v.agent, v.session_id) for v in body.violations})
        if body.exchanges:
            conn.execute(
                """UPDATE inventory i SET devices_seen = (SELECT count(*) FROM inventory_devices d
                       WHERE d.agent = i.agent AND d.kind = i.kind AND d.name = i.name)"""
            )
    return {
        "accepted": {
            "exchanges": len(body.exchanges),
            "session_events": len(body.session_events),
            "violations": len(body.violations),
        }
    }


def load_policy(conn) -> dict[str, Any]:
    p = conn.execute("SELECT mode, block_unreviewed, version FROM policy WHERE id = 1").fetchone()
    entries = conn.execute(
        "SELECT agent, kind, name, state FROM inventory WHERE state <> 'unreviewed' ORDER BY agent, kind, name"
    ).fetchall()
    return {
        "version": p["version"],
        "mode": p["mode"],
        "block_unreviewed": p["block_unreviewed"],
        "entries": entries,
    }


@app.get("/v1/policy")
def device_policy(_device_id: int = Depends(device_auth)) -> dict[str, Any]:
    with db.pool().connection() as conn:
        return load_policy(conn)


# ---------------------------------------------------------------------------
# Admin auth
# ---------------------------------------------------------------------------


def _serializer() -> URLSafeTimedSerializer:
    return URLSafeTimedSerializer(os.environ["ATTESTYX_SESSION_SECRET"], salt="attestyx-admin")


class LoginIn(BaseModel):
    password: str


_login_failures: list[float] = []


@app.post("/api/login")
def login(body: LoginIn, response: Response) -> dict[str, str]:
    now = time.time()
    _login_failures[:] = [t for t in _login_failures if now - t < 300]
    if len(_login_failures) >= 10:
        raise HTTPException(429, "too many attempts; wait a few minutes")
    expected = os.environ.get("ATTESTYX_ADMIN_PASSWORD", "")
    if not expected or not hmac.compare_digest(body.password, expected):
        _login_failures.append(now)
        raise HTTPException(401, "wrong password")
    token = _serializer().dumps({"user": "admin"})
    response.set_cookie(
        SESSION_COOKIE, token, max_age=SESSION_MAX_AGE, httponly=True, samesite="strict",
        secure=os.environ.get("ATTESTYX_SECURE_COOKIES") == "1",
    )
    with db.pool().connection() as conn:
        conn.execute("INSERT INTO audit_log (actor, action) VALUES ('admin', 'login')")
    return {"user": "admin"}


@app.post("/api/logout")
def logout(response: Response) -> dict[str, bool]:
    response.delete_cookie(SESSION_COOKIE)
    return {"ok": True}


def admin(request: Request) -> str:
    token = request.cookies.get(SESSION_COOKIE)
    if not token:
        raise HTTPException(401, "login required")
    try:
        data = _serializer().loads(token, max_age=SESSION_MAX_AGE)
    except (BadSignature, SignatureExpired):
        raise HTTPException(401, "login required")
    # Mutations must come from the dashboard itself (CSRF): require the JSON
    # header a cross-site form cannot send.
    if request.method not in ("GET", "HEAD") and request.headers.get("x-attestyx") != "1":
        raise HTTPException(403, "missing x-attestyx header")
    return data["user"]


def audit(conn, actor: str, action: str, target: str | None = None) -> None:
    conn.execute("INSERT INTO audit_log (actor, action, target) VALUES (%s, %s, %s)", (actor, action, target))


# ---------------------------------------------------------------------------
# Admin API
# ---------------------------------------------------------------------------


@app.get("/api/me")
def me(user: str = Depends(admin)) -> dict[str, str]:
    return {"user": user}


@app.get("/api/overview")
def overview(_user: str = Depends(admin)) -> dict[str, Any]:
    with db.pool().connection() as conn:
        counts = conn.execute(
            """SELECT
                 (SELECT count(*) FROM devices) AS devices,
                 (SELECT count(*) FROM exchanges WHERE method = 'POST') AS exchanges,
                 (SELECT count(DISTINCT (agent, session_id)) FROM session_events) AS sessions,
                 (SELECT count(*) FROM inventory WHERE state = 'unreviewed') AS unreviewed,
                 (SELECT count(*) FROM inventory WHERE state = 'denied') AS denied,
                 (SELECT count(*) FROM violations WHERE at > now() - interval '7 days') AS violations_7d,
                 (SELECT count(*) FROM turns t LEFT JOIN turn_reviews r USING (device_id, agent, session_id, turn_id)
                    WHERE t.severity = 'CRITICAL' AND (r.turn_id IS NULL OR CASE t.severity WHEN 'CRITICAL' THEN 3 WHEN 'HIGH' THEN 2 WHEN 'MEDIUM' THEN 1 ELSE 0 END > CASE r.severity_at_review WHEN 'CRITICAL' THEN 3 WHEN 'HIGH' THEN 2 WHEN 'MEDIUM' THEN 1 ELSE 0 END)) AS open_critical,
                 (SELECT count(*) FROM turns t LEFT JOIN turn_reviews r USING (device_id, agent, session_id, turn_id)
                    WHERE t.severity = 'HIGH' AND (r.turn_id IS NULL OR CASE t.severity WHEN 'CRITICAL' THEN 3 WHEN 'HIGH' THEN 2 WHEN 'MEDIUM' THEN 1 ELSE 0 END > CASE r.severity_at_review WHEN 'CRITICAL' THEN 3 WHEN 'HIGH' THEN 2 WHEN 'MEDIUM' THEN 1 ELSE 0 END)) AS open_high,
                 (SELECT count(*) FROM sessions_index) AS sessions_scored,
                 (SELECT count(*) FROM scoring_queue) AS scoring_queue,
                 (SELECT count(*) FROM exchanges WHERE error LIKE 'blocked by attestyx policy%%'
                    AND started_at > now() - interval '7 days') AS blocked_7d"""
        ).fetchone()
        agents = conn.execute(
            """SELECT agent, count(DISTINCT session_id) AS sessions, count(*) FILTER (WHERE kind = 'user_prompt') AS prompts,
                      max(ts) AS last_activity
               FROM session_events GROUP BY agent ORDER BY sessions DESC"""
        ).fetchall()
        models = conn.execute(
            """SELECT model, count(*) AS requests FROM exchanges WHERE model IS NOT NULL
               GROUP BY model ORDER BY requests DESC LIMIT 10"""
        ).fetchall()
        policy = conn.execute("SELECT mode, block_unreviewed, version FROM policy WHERE id = 1").fetchone()
        daily = conn.execute(
            """SELECT d::date AS day,
                      (SELECT count(*) FROM exchanges x WHERE x.started_at >= d AND x.started_at < d + interval '1 day'
                         AND x.method = 'POST') AS requests,
                      (SELECT count(*) FROM exchanges x WHERE x.started_at >= d AND x.started_at < d + interval '1 day'
                         AND x.error LIKE 'blocked by attestyx policy%%') AS blocked
               FROM generate_series(date_trunc('day', now()) - interval '13 days', date_trunc('day', now()), interval '1 day') d
               ORDER BY d"""
        ).fetchall()
        proxy_agents = conn.execute(
            """SELECT summary->>'agent' AS agent, count(*) AS requests, count(DISTINCT session_id) AS sessions,
                      max(started_at) AS last_activity
               FROM exchanges WHERE summary->>'agent' IS NOT NULL GROUP BY 1 ORDER BY requests DESC"""
        ).fetchall()
    return {"counts": counts, "agents": agents, "proxy_agents": proxy_agents, "models": models, "policy": policy,
            "daily": daily}


@app.get("/api/exchanges")
def exchanges_list(
    _user: str = Depends(admin), agent: str | None = None, blocked: bool | None = None, limit: int = 200
) -> list[dict[str, Any]]:
    """Recent model requests seen by laptop proxies (prompt excerpts, no bodies)."""
    with db.pool().connection() as conn:
        audit(conn, _user, "list_exchanges", f"agent={agent} blocked={blocked}")
        return conn.execute(
            """SELECT x.device_id, x.id, x.started_at, x.duration_ms, x.provider, x.method, x.path, x.status,
                      x.error, x.session_id, x.model, x.kind, left(x.prompt, 400) AS prompt,
                      x.summary->>'agent' AS agent, x.os_user, d.name AS device_name,
                      coalesce(x.error LIKE 'blocked by attestyx policy%%', false) AS blocked
               FROM exchanges x JOIN devices d ON d.id = x.device_id
               WHERE x.method = 'POST'
                 AND (%(agent)s::text IS NULL OR x.summary->>'agent' = %(agent)s)
                 AND (%(blocked)s::bool IS NULL OR coalesce(x.error LIKE 'blocked by attestyx policy%%', false) = %(blocked)s)
               ORDER BY x.started_at DESC LIMIT %(limit)s""",
            {"agent": agent, "blocked": blocked, "limit": min(limit, 2000)},
        ).fetchall()


SEVERITY_RANK_SQL = "CASE {col} WHEN 'CRITICAL' THEN 3 WHEN 'HIGH' THEN 2 WHEN 'MEDIUM' THEN 1 ELSE 0 END"


@app.get("/api/sessions")
def sessions(
    _user: str = Depends(admin), agent: str | None = None, min_severity: str | None = None, q: str | None = None,
    sort: Literal["risk", "recent"] = "risk", bypassed: bool = False, limit: int = 300,
) -> list[dict[str, Any]]:
    """One row per conversation (built by the scoring worker)."""
    rank = SEVERITY_RANK_SQL.format(col="s.severity")
    with db.pool().connection() as conn:
        return conn.execute(
            f"""SELECT s.device_id, s.agent, s.session_id, s.first_at, s.last_at, s.turns, s.requests, s.severity,
                       s.risk_tags, s.first_prompt, s.cwd, s.model, s.os_user, s.host, s.origin, s.coverage,
                       d.name AS device_name,
                       (SELECT count(*) FROM turns t LEFT JOIN turn_reviews r USING (device_id, agent, session_id, turn_id)
                         WHERE t.device_id = s.device_id AND t.agent = s.agent AND t.session_id = s.session_id
                           AND t.severity IN ('HIGH', 'CRITICAL') AND (r.turn_id IS NULL OR CASE t.severity WHEN 'CRITICAL' THEN 3 WHEN 'HIGH' THEN 2 WHEN 'MEDIUM' THEN 1 ELSE 0 END > CASE r.severity_at_review WHEN 'CRITICAL' THEN 3 WHEN 'HIGH' THEN 2 WHEN 'MEDIUM' THEN 1 ELSE 0 END)) AS open_turns
                FROM sessions_index s JOIN devices d ON d.id = s.device_id
                WHERE (%(agent)s::text IS NULL OR s.agent = %(agent)s)
                  AND {rank} >= %(min_rank)s
                  AND (NOT %(bypassed)s OR s.coverage IN ('BYPASSED', 'PARTIAL'))
                  AND (%(q)s::text IS NULL OR s.first_prompt ILIKE %(like)s OR s.cwd ILIKE %(like)s
                       OR s.os_user ILIKE %(like)s OR d.name ILIKE %(like)s OR s.session_id = %(q)s)
                ORDER BY {rank + " DESC, " if sort == "risk" else ""}s.last_at DESC NULLS LAST
                LIMIT %(limit)s""",
            {"agent": agent, "min_rank": risk.RANK.get((min_severity or "LOW").upper(), 0), "q": q or None, "bypassed": bypassed,
             "like": f"%{q}%" if q else None, "limit": min(limit, 2000)},
        ).fetchall()


TURN_COLUMNS = """t.turn_id, t.seq, t.origin, t.started_at, t.ended_at, t.prompt, t.prompt_english, t.reply, t.steps,
                  t.tool_calls, t.requests, t.blocked, t.severity, t.risk_tags, t.evidence,
                  r.verdict, r.note AS review_note, r.reviewed_by, r.reviewed_at"""


@app.get("/api/session")
def session_detail(device_id: int, agent: str, session_id: str, user: str = Depends(admin)) -> dict[str, Any]:
    """Session header + its turns (without steps; open a turn with /api/turn)."""
    with db.pool().connection() as conn:
        s = conn.execute(
            """SELECT s.*, d.name AS device_name FROM sessions_index s JOIN devices d ON d.id = s.device_id
               WHERE s.device_id = %s AND s.agent = %s AND s.session_id = %s""",
            (device_id, agent, session_id),
        ).fetchone()
        if not s:
            raise HTTPException(404, "session not found (it may still be scoring)")
        audit(conn, user, "view_session", f"{device_id}/{agent}/{session_id}")
        turns = conn.execute(
            f"""SELECT {TURN_COLUMNS} FROM turns t
                LEFT JOIN turn_reviews r USING (device_id, agent, session_id, turn_id)
                WHERE t.device_id = %s AND t.agent = %s AND t.session_id = %s ORDER BY t.seq""",
            (device_id, agent, session_id),
        ).fetchall()
    for t in turns:  # the list only needs a preview (secrets hidden); the full text comes with /api/turn
        t["prompt"] = chains.mask_secret_values((t["prompt"] or "")[:2000] or None)[0]
        t["reply"] = chains.mask_secret_values((t["reply"] or "")[:600] or None)[0]
    return {"session": s, "turns": turns}


def _step(e: dict[str, Any]) -> dict[str, Any]:
    tool, raw = e.get("tool_name") or "", e.get("tool_input")
    if e["kind"] == "context":  # skill / AGENTS.md text loaded into the agent
        return {"key": f"{e['source_file']}#{e['pos']}", "kind": "skill_text", "ts": e.get("ts"),
                "subagent": risk.is_subagent(e["source_file"]), "text": (e.get("text") or "")[:20000]}
    if e["kind"] == "user_prompt" and not risk.is_subagent(e["source_file"]):
        cls, clean = risk.classify_user_text(e.get("text"))
        if cls != "prompt":
            kind = {"slash": "user_prompt", "shell": "user_shell", "shell_output": "tool_result", "system": "system_text"}[cls]
            e = {**e, "kind": kind, "text": clean}
    cmd = risk.command_of(tool, raw) if e["kind"] == "tool_call" else None
    paths = risk.paths_of(tool, raw) if e["kind"] == "tool_call" and cmd is None else []
    return {
        "key": f"{e['source_file']}#{e['pos']}", "kind": e["kind"], "ts": e.get("ts"),
        "subagent": risk.is_subagent(e["source_file"]),
        "tool": tool if e["kind"] == "tool_call" else None,
        "command": cmd, "paths": paths,
        "input": None if cmd is not None else (raw or "")[:4000] or None,
        "text": (e.get("text") or "")[:20000] or None,
    }


@app.get("/api/turn")
def turn_detail(device_id: int, agent: str, session_id: str, turn_id: str, reveal: bool = False,
                user: str = Depends(admin)) -> dict[str, Any]:
    """Everything that happened in one turn, in order. Secrets are hidden unless `reveal` (audited separately)."""
    with db.pool().connection() as conn:
        t = conn.execute(
            f"""SELECT {TURN_COLUMNS}, t.ts_from, t.ts_to, t.exchange_ids FROM turns t
                LEFT JOIN turn_reviews r USING (device_id, agent, session_id, turn_id)
                WHERE t.device_id = %s AND t.agent = %s AND t.session_id = %s AND t.turn_id = %s""",
            (device_id, agent, session_id, turn_id),
        ).fetchone()
        if not t:
            raise HTTPException(404, "turn not found")
        audit(conn, user, "reveal_secrets" if reveal else "view_turn", f"{device_id}/{agent}/{session_id}/{turn_id}")
        steps: list[dict[str, Any]] = []
        if t["origin"] == "file" and t["ts_from"]:
            rows = conn.execute(
                """SELECT source_file, pos, ts, kind, text, tool_name, tool_input FROM session_events
                   WHERE device_id = %s AND agent = %s AND session_id = %s AND kind = ANY(%s)
                     AND ts >= %s AND (%s::text IS NULL OR ts < %s)
                   ORDER BY ts, source_file, pos LIMIT 3000""",
                (device_id, agent, session_id, list(risk.TURN_KINDS), t["ts_from"], t["ts_to"], t["ts_to"]),
            ).fetchall()
            steps = [_step(e) for e in rows if e["kind"] != "context" or risk.SKILL_TEXT.match(e["text"] or "")]
        feedback = conn.execute(
            """SELECT step_key AS step, piece, flag, label, reviewed_by, reviewed_at FROM model_feedback
               WHERE device_id = %s AND agent = %s AND session_id = %s AND turn_id = %s""",
            (device_id, agent, session_id, turn_id)).fetchall()
        exchanges = conn.execute(
            """SELECT id, started_at, status, error, model, kind, prompt, reply, summary->'tool_calls' AS tool_calls
               FROM exchanges WHERE device_id = %s AND id = ANY(%s) ORDER BY started_at""",
            (device_id, t["exchange_ids"]),
        ).fetchall()
        if t["origin"] == "proxy":
            for x in exchanges:
                for i, c in enumerate(x["tool_calls"] or []):
                    raw = c.get("input") if isinstance(c.get("input"), str) else json.dumps(c.get("input") or c.get("arguments") or {})
                    steps.append(_step({"source_file": f"x:{x['id']}", "pos": i, "ts": x["started_at"], "kind": "tool_call",
                                        "tool_name": c.get("name"), "tool_input": raw}) | {"key": f"x:{x['id']}:{i}"})
                if x["reply"]:
                    steps.append({"key": f"x:{x['id']}:reply", "kind": "assistant_text", "ts": x["started_at"],
                                  "text": x["reply"][:20000], "subagent": False})
    hidden = 0
    if not reveal:
        for st in steps:
            for k in ("text", "command", "input"):
                st[k], n = chains.mask_secret_values(st.get(k))
                hidden += n
        for k in ("prompt", "reply"):
            t[k], n = chains.mask_secret_values(t.get(k))
            hidden += n
    t["secrets_hidden"] = hidden
    t["revealed"] = reveal
    t["model_feedback"] = feedback
    t["model_flags"] = list(step_model.get().flags) if step_model.get() else []
    t["steps"] = steps
    t["exchanges"] = [
        {"id": x["id"], "started_at": x["started_at"], "status": x["status"], "model": x["model"], "kind": x["kind"],
         "blocked": (x["error"] or "").startswith("blocked by attestyx policy")} for x in exchanges]
    for k in ("ts_from", "ts_to", "exchange_ids"):
        t.pop(k, None)
    return t


class ReviewIn(BaseModel):
    device_id: int
    agent: str
    session_id: str
    turn_id: str
    verdict: Literal["confirmed", "false_positive", "clear"]
    note: str | None = Field(default=None, max_length=2000)


@app.post("/api/review")
def review(body: ReviewIn, user: str = Depends(admin)) -> dict[str, Any]:
    key = (body.device_id, body.agent, body.session_id, body.turn_id)
    with db.pool().connection() as conn, conn.transaction():
        t = conn.execute(
            "SELECT severity FROM turns WHERE device_id = %s AND agent = %s AND session_id = %s AND turn_id = %s", key
        ).fetchone()
        if not t:
            raise HTTPException(404, "turn not found")
        if body.verdict == "clear":
            conn.execute("DELETE FROM turn_reviews WHERE device_id = %s AND agent = %s AND session_id = %s AND turn_id = %s", key)
        else:
            conn.execute(
                """INSERT INTO turn_reviews (device_id, agent, session_id, turn_id, verdict, note, severity_at_review, reviewed_by)
                   VALUES (%s,%s,%s,%s,%s,%s,%s,%s)
                   ON CONFLICT (device_id, agent, session_id, turn_id) DO UPDATE SET verdict = EXCLUDED.verdict,
                       note = EXCLUDED.note, severity_at_review = EXCLUDED.severity_at_review,
                       reviewed_by = EXCLUDED.reviewed_by, reviewed_at = now()""",
                (*key, body.verdict, body.note, t["severity"], user),
            )
        audit(conn, user, f"review_{body.verdict}", "/".join(map(str, key)))
    return {"ok": True}


class ModelFeedbackIn(BaseModel):
    device_id: int
    agent: str
    session_id: str
    turn_id: str
    step: str = Field(max_length=2000)
    flag: str
    label: Literal["right", "wrong", "missed", "clear"]
    piece: str | None = Field(default=None, max_length=64)   # required for right / wrong (the window shown)


@app.post("/api/model-feedback")
def model_feedback(body: ModelFeedbackIn, user: str = Depends(admin)) -> dict[str, Any]:
    """A reviewer says the model's flag on a step is right / wrong, or that the model missed a flag.
    The server works out the text, channel and score itself; the client only names the step, piece and flag."""
    m = step_model.get()
    if m is None:
        raise HTTPException(409, "the step-risk model is not loaded")
    if body.flag not in m.flags:
        raise HTTPException(422, "unknown flag")
    src, _, pos = body.step.rpartition("#")
    if not src or not pos.isdigit():
        raise HTTPException(422, "feedback is only possible on steps from the agent's session file")
    key = (body.device_id, body.agent, body.session_id)
    with db.pool().connection() as conn, conn.transaction():
        t = conn.execute("SELECT ts_from, ts_to FROM turns WHERE device_id = %s AND agent = %s AND session_id = %s AND turn_id = %s",
                         (*key, body.turn_id)).fetchone()
        e = conn.execute(
            """SELECT source_file, pos, ts, kind, text, tool_name, tool_input FROM session_events
               WHERE device_id = %s AND agent = %s AND session_id = %s AND source_file = %s AND pos = %s""",
            (*key, src, int(pos))).fetchone()
        if not t or not e:
            raise HTTPException(404, "turn or step not found")
        if t["ts_from"] and (e["ts"] is None or e["ts"] < t["ts_from"] or (t["ts_to"] and e["ts"] >= t["ts_to"])):
            raise HTTPException(422, "step is not part of this turn")
        ps = [(ch, text, step_model.piece_hash(m.name, ch, text)) for _, ch, text in step_model.pieces([e])]
        if not ps:
            raise HTTPException(422, "the model does not score this step")
        if body.piece:
            ps = [p for p in ps if p[2] == body.piece]
            if not ps:
                raise HTTPException(409, "the step's text changed since it was scored; reload the turn")
        elif body.label in ("right", "wrong") or len(ps) > 1:
            raise HTTPException(422, "piece is required for this step")
        channel, _, piece = ps[0]
        target = "/".join(map(str, (*key, body.step, body.flag)))
        if body.label == "clear":
            conn.execute("""DELETE FROM model_feedback WHERE device_id = %s AND agent = %s AND session_id = %s
                            AND step_key = %s AND piece = %s AND flag = %s""", (*key, body.step, piece, body.flag))
        else:
            row = conn.execute("SELECT scores FROM step_scores WHERE h = %s", (piece,)).fetchone()
            j = m.flags.index(body.flag)
            score = float(row["scores"][j]) if row else None
            raised = (score is not None and score >= m.thresholds[j] and body.flag in step_model.in_scope(channel, m.flags))
            if body.label in ("right", "wrong") and not raised:
                raise HTTPException(422, "the model did not raise this flag on this text; use 'missed' instead")
            if body.label == "missed" and raised:
                raise HTTPException(422, "the model already raised this flag; use 'right' or 'wrong'")
            conn.execute(
                """INSERT INTO model_feedback (device_id, agent, session_id, step_key, piece, flag, label, turn_id, model,
                       channel, score, threshold, reviewed_by)
                   VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
                   ON CONFLICT (device_id, agent, session_id, step_key, piece, flag) DO UPDATE SET
                       label = EXCLUDED.label, turn_id = EXCLUDED.turn_id, model = EXCLUDED.model, score = EXCLUDED.score,
                       threshold = EXCLUDED.threshold, reviewed_by = EXCLUDED.reviewed_by, reviewed_at = now()""",
                (*key, body.step, piece, body.flag, body.label, body.turn_id, m.name, channel, score, m.thresholds[j], user))
        audit(conn, user, f"model_feedback_{body.label}", target)
    return {"ok": True, "piece": piece}


@app.get("/api/triage")
def triage(_user: str = Depends(admin), limit: int = 50) -> list[dict[str, Any]]:
    """HIGH / CRITICAL turns nobody has reviewed yet, worst and newest first."""
    rank = SEVERITY_RANK_SQL.format(col="t.severity")
    with db.pool().connection() as conn:
        return conn.execute(
            f"""SELECT t.device_id, t.agent, t.session_id, t.turn_id, t.seq, t.started_at, t.severity, t.risk_tags,
                       left(t.prompt, 300) AS prompt, t.evidence->0 AS top, s.cwd, s.os_user, d.name AS device_name
                FROM turns t JOIN sessions_index s USING (device_id, agent, session_id)
                JOIN devices d ON d.id = t.device_id
                LEFT JOIN turn_reviews r USING (device_id, agent, session_id, turn_id)
                WHERE t.severity IN ('HIGH', 'CRITICAL') AND (r.turn_id IS NULL OR CASE t.severity WHEN 'CRITICAL' THEN 3 WHEN 'HIGH' THEN 2 WHEN 'MEDIUM' THEN 1 ELSE 0 END > CASE r.severity_at_review WHEN 'CRITICAL' THEN 3 WHEN 'HIGH' THEN 2 WHEN 'MEDIUM' THEN 1 ELSE 0 END)
                ORDER BY {rank} DESC, t.started_at DESC NULLS LAST LIMIT %s""",
            (min(limit, 500),),
        ).fetchall()


@app.get("/api/risk-rules")
def risk_rules(_user: str = Depends(admin)) -> dict[str, Any]:
    return {"version": risk.RULES_VERSION, "rules": risk.RULES}


@app.get("/api/exchanges/{device_id}/{exchange_id}")
def exchange_detail(device_id: int, exchange_id: str, bodies: bool = False, user: str = Depends(admin)) -> dict[str, Any]:
    import zstandard

    with db.pool().connection() as conn:
        audit(conn, user, "view_exchange" + ("_bodies" if bodies else ""), f"{device_id}/{exchange_id}")
        x = conn.execute(
            """SELECT x.*, d.name AS device_name FROM exchanges x JOIN devices d ON d.id = x.device_id
               WHERE x.device_id = %s AND x.id = %s""",
            (device_id, exchange_id),
        ).fetchone()
        if not x:
            raise HTTPException(404, "not found")
        if bodies:
            b = conn.execute(
                "SELECT req_body, resp_body FROM exchange_bodies WHERE device_id = %s AND id = %s", (device_id, exchange_id)
            ).fetchone()
            d = zstandard.ZstdDecompressor()

            def unpack(v):
                if not v:
                    return None
                return d.decompressobj().decompress(bytes(v)).decode("utf-8", "replace")

            x["req_body"] = unpack(b["req_body"]) if b else None
            x["resp_body"] = unpack(b["resp_body"]) if b else None
    return x


@app.get("/api/inventory")
def inventory(_user: str = Depends(admin), kind: str | None = None, state: str | None = None) -> list[dict[str, Any]]:
    with db.pool().connection() as conn:
        return conn.execute(
            """SELECT agent, kind, name, state, first_seen, last_seen, devices_seen, reviewed_by, reviewed_at
               FROM inventory WHERE (%(kind)s::text IS NULL OR kind = %(kind)s)
                 AND (%(state)s::text IS NULL OR state = %(state)s)
               ORDER BY (state = 'unreviewed') DESC, agent, kind, name""",
            {"kind": kind, "state": state},
        ).fetchall()


class InventoryUpdate(BaseModel):
    items: list[dict[str, str]]  # [{agent, kind, name}]
    state: Literal["approved", "denied", "unreviewed"]


def bump_policy(conn) -> None:
    conn.execute("UPDATE policy SET version = version + 1, updated_at = now() WHERE id = 1")


@app.put("/api/inventory")
def update_inventory(body: InventoryUpdate, user: str = Depends(admin)) -> dict[str, int]:
    with db.pool().connection() as conn, conn.transaction():
        n = 0
        for it in body.items:
            n += conn.execute(
                """UPDATE inventory SET state = %s, reviewed_by = %s, reviewed_at = now()
                   WHERE agent = %s AND kind = %s AND name = %s""",
                (body.state, user, it.get("agent"), it.get("kind"), it.get("name")),
            ).rowcount
        bump_policy(conn)
        audit(conn, user, f"inventory_{body.state}", json.dumps(body.items)[:2000])
    return {"updated": n}


@app.get("/api/policy")
def get_policy(_user: str = Depends(admin)) -> dict[str, Any]:
    with db.pool().connection() as conn:
        p = load_policy(conn)
        p["enroll_token_hint"] = "set ATTESTYX_ENROLL_TOKEN in server/.env"
        return p


class PolicyUpdate(BaseModel):
    mode: Literal["report", "block"]
    block_unreviewed: bool = False


@app.put("/api/policy")
def put_policy(body: PolicyUpdate, user: str = Depends(admin)) -> dict[str, Any]:
    with db.pool().connection() as conn, conn.transaction():
        conn.execute(
            "UPDATE policy SET mode = %s, block_unreviewed = %s, version = version + 1, updated_at = now() WHERE id = 1",
            (body.mode, body.block_unreviewed),
        )
        audit(conn, user, "policy_update", body.model_dump_json())
        return load_policy(conn)


@app.get("/api/violations")
def violations(_user: str = Depends(admin), limit: int = 500) -> list[dict[str, Any]]:
    with db.pool().connection() as conn:
        return conn.execute(
            """SELECT v.*, d.name AS device_name, d.os_user FROM violations v JOIN devices d ON d.id = v.device_id
               ORDER BY v.at DESC LIMIT %s""",
            (min(limit, 5000),),
        ).fetchall()


@app.get("/api/devices")
def devices(_user: str = Depends(admin)) -> list[dict[str, Any]]:
    with db.pool().connection() as conn:
        return conn.execute(
            """SELECT d.id, d.name, d.os_user, d.enrolled_at, d.last_seen_at,
                      (SELECT count(*) FROM exchanges x WHERE x.device_id = d.id) AS exchanges,
                      (SELECT count(DISTINCT (agent, session_id)) FROM session_events e WHERE e.device_id = d.id) AS sessions
               FROM devices d ORDER BY d.last_seen_at DESC NULLS LAST"""
        ).fetchall()


@app.get("/api/audit")
def audit_log(_user: str = Depends(admin), limit: int = 200) -> list[dict[str, Any]]:
    with db.pool().connection() as conn:
        return conn.execute("SELECT * FROM audit_log ORDER BY at DESC LIMIT %s", (min(limit, 2000),)).fetchall()


# ---------------------------------------------------------------------------
# Dashboard (static single page; all data comes from the admin API)
# ---------------------------------------------------------------------------


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    if not request.url.path.startswith("/v1/"):
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
            "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
        )
    return response


if STATIC.is_dir():
    app.mount("/static", StaticFiles(directory=STATIC), name="static")


@app.get("/")
def index() -> FileResponse:
    return FileResponse(STATIC / "index.html")
