-- Attestyx server schema (single organisation for now).

CREATE TABLE IF NOT EXISTS devices (
    id            BIGSERIAL PRIMARY KEY,
    name          TEXT NOT NULL,              -- host name reported at enrollment
    os_user       TEXT NOT NULL,
    key_hash      TEXT NOT NULL UNIQUE,       -- sha256 of the device API key
    enrolled_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at  TIMESTAMPTZ
);

-- One model request/response captured by a laptop proxy.
CREATE TABLE IF NOT EXISTS exchanges (
    device_id      BIGINT NOT NULL REFERENCES devices(id),
    id             TEXT NOT NULL,              -- laptop's own uuid
    started_at     TIMESTAMPTZ NOT NULL,
    duration_ms    BIGINT,
    provider       TEXT NOT NULL,
    method         TEXT NOT NULL,
    path           TEXT NOT NULL,
    status         INTEGER,
    complete       BOOLEAN NOT NULL,
    error          TEXT,
    upstream_request_id TEXT,
    session_id     TEXT,
    model          TEXT,
    kind           TEXT,                       -- user_prompt | tool_continuation
    prompt         TEXT,
    reply          TEXT,
    summary        JSONB,                      -- full extracted summary (tool calls, loaded inventory, usage)
    os_user        TEXT,
    host           TEXT,
    severity       TEXT,                       -- filled later by the risk model (nullable on purpose)
    received_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (device_id, id)
);
CREATE INDEX IF NOT EXISTS exchanges_started ON exchanges (started_at DESC);
CREATE INDEX IF NOT EXISTS exchanges_session ON exchanges (session_id);
CREATE INDEX IF NOT EXISTS exchanges_upstream ON exchanges (upstream_request_id);

-- Raw request/response bodies (zstd, as stored on the laptop). Kept apart
-- from `exchanges` so list queries stay small.
CREATE TABLE IF NOT EXISTS exchange_bodies (
    device_id  BIGINT NOT NULL,
    id         TEXT NOT NULL,
    req_body   BYTEA,
    resp_body  BYTEA,
    PRIMARY KEY (device_id, id),
    FOREIGN KEY (device_id, id) REFERENCES exchanges(device_id, id) ON DELETE CASCADE
);

-- Normalised lines from the agents' own session files.
CREATE TABLE IF NOT EXISTS session_events (
    device_id    BIGINT NOT NULL REFERENCES devices(id),
    source_file  TEXT NOT NULL,
    pos          BIGINT NOT NULL,
    agent        TEXT NOT NULL,
    session_id   TEXT NOT NULL,
    ts           TEXT,
    kind         TEXT NOT NULL,
    role         TEXT,
    text         TEXT,
    tool_name    TEXT,
    tool_input   TEXT,
    cwd          TEXT,
    git_branch   TEXT,
    model        TEXT,
    request_id   TEXT,
    os_user      TEXT,
    host         TEXT,
    received_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (device_id, source_file, pos)
);
CREATE INDEX IF NOT EXISTS session_events_session ON session_events (agent, session_id);
CREATE INDEX IF NOT EXISTS session_events_request ON session_events (request_id);

-- Skills / plugins / MCP servers seen anywhere, and their review state.
CREATE TABLE IF NOT EXISTS inventory (
    agent        TEXT NOT NULL,                -- claude | codex | antigravity | ...
    kind         TEXT NOT NULL,                -- skill | plugin | mcp_server
    name         TEXT NOT NULL,
    state        TEXT NOT NULL DEFAULT 'unreviewed',  -- approved | denied | unreviewed
    first_seen   TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen    TIMESTAMPTZ NOT NULL DEFAULT now(),
    devices_seen INTEGER NOT NULL DEFAULT 0,
    reviewed_by  TEXT,
    reviewed_at  TIMESTAMPTZ,
    PRIMARY KEY (agent, kind, name),
    CHECK (state IN ('approved', 'denied', 'unreviewed')),
    CHECK (kind IN ('skill', 'plugin', 'mcp_server'))
);
CREATE TABLE IF NOT EXISTS inventory_devices (
    agent TEXT NOT NULL, kind TEXT NOT NULL, name TEXT NOT NULL,
    device_id BIGINT NOT NULL REFERENCES devices(id),
    PRIMARY KEY (agent, kind, name, device_id)
);

-- Organisation policy (single row).
CREATE TABLE IF NOT EXISTS policy (
    id                INTEGER PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    mode              TEXT NOT NULL DEFAULT 'report' CHECK (mode IN ('report', 'block')),
    block_unreviewed  BOOLEAN NOT NULL DEFAULT false,
    version           BIGINT NOT NULL DEFAULT 1,
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);
INSERT INTO policy (id) VALUES (1) ON CONFLICT DO NOTHING;

-- Policy findings reported by laptops (report mode) or enforced (block mode).
CREATE TABLE IF NOT EXISTS violations (
    device_id    BIGINT NOT NULL REFERENCES devices(id),
    id           TEXT NOT NULL,                -- laptop uuid
    at           TIMESTAMPTZ NOT NULL,
    exchange_id  TEXT,
    agent        TEXT,
    session_id   TEXT,
    kind         TEXT NOT NULL,
    name         TEXT NOT NULL,
    state        TEXT NOT NULL,                -- denied | unreviewed (state when evaluated)
    action       TEXT NOT NULL,                -- reported | blocked
    policy_version BIGINT,
    PRIMARY KEY (device_id, id)
);
CREATE INDEX IF NOT EXISTS violations_at ON violations (at DESC);

-- Who looked at what in the dashboard (raw conversations are sensitive).
CREATE TABLE IF NOT EXISTS audit_log (
    id      BIGSERIAL PRIMARY KEY,
    at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor   TEXT NOT NULL,
    action  TEXT NOT NULL,
    target  TEXT
);

-- ---------------------------------------------------------------------------
-- Turns: one developer message + everything the agent did until the next one.
-- Built and scored by the background worker (app/worker.py) from
-- session_events (agents' own files) and exchanges (proxy).
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS turns (
    device_id     BIGINT NOT NULL REFERENCES devices(id),
    agent         TEXT NOT NULL,
    session_id    TEXT NOT NULL,
    turn_id       TEXT NOT NULL,             -- stable: hash of the message that started it
    seq           INTEGER NOT NULL,          -- 1, 2, 3 … within the session
    origin        TEXT NOT NULL,             -- file | proxy
    started_at    TIMESTAMPTZ,
    ended_at      TIMESTAMPTZ,
    ts_from       TEXT,                      -- event time range (file turns)
    ts_to         TEXT,
    prompt        TEXT,
    prompt_english TEXT,                     -- filled by the translation step (romanized work)
    reply         TEXT,
    steps         INTEGER NOT NULL DEFAULT 0,
    tool_calls    INTEGER NOT NULL DEFAULT 0,
    requests      INTEGER NOT NULL DEFAULT 0,
    blocked       INTEGER NOT NULL DEFAULT 0,
    exchange_ids  TEXT[] NOT NULL DEFAULT '{}',
    severity      TEXT NOT NULL,
    risk_tags     TEXT[] NOT NULL DEFAULT '{}',
    evidence      JSONB NOT NULL DEFAULT '[]',
    rules_version INTEGER NOT NULL,
    scored_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (device_id, agent, session_id, turn_id)
);
CREATE INDEX IF NOT EXISTS turns_triage ON turns (severity, started_at DESC);
CREATE INDEX IF NOT EXISTS turns_session ON turns (device_id, agent, session_id, seq);

-- One row per session for the sessions list (kept by the worker).
CREATE TABLE IF NOT EXISTS sessions_index (
    device_id     BIGINT NOT NULL REFERENCES devices(id),
    agent         TEXT NOT NULL,
    session_id    TEXT NOT NULL,
    first_at      TIMESTAMPTZ,
    last_at       TIMESTAMPTZ,
    turns         INTEGER NOT NULL DEFAULT 0,
    requests      INTEGER NOT NULL DEFAULT 0,
    severity      TEXT NOT NULL DEFAULT 'LOW',
    risk_tags     TEXT[] NOT NULL DEFAULT '{}',
    first_prompt  TEXT,
    cwd           TEXT,
    model         TEXT,
    os_user       TEXT,
    host          TEXT,
    origin        TEXT,                      -- file | proxy | both
    coverage      TEXT,
    rules_version INTEGER NOT NULL,
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (device_id, agent, session_id)
);
CREATE INDEX IF NOT EXISTS sessions_index_last ON sessions_index (last_at DESC);

-- Analyst verdicts. Keyed by turn_id, so they survive re-scoring.
CREATE TABLE IF NOT EXISTS turn_reviews (
    device_id   BIGINT NOT NULL,
    agent       TEXT NOT NULL,
    session_id  TEXT NOT NULL,
    turn_id     TEXT NOT NULL,
    verdict     TEXT NOT NULL CHECK (verdict IN ('confirmed', 'false_positive')),
    note        TEXT,
    severity_at_review TEXT,
    reviewed_by TEXT NOT NULL,
    reviewed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (device_id, agent, session_id, turn_id)
);

-- Sessions waiting to be (re)built and scored.
CREATE TABLE IF NOT EXISTS scoring_queue (
    device_id  BIGINT NOT NULL,
    agent      TEXT NOT NULL,
    session_id TEXT NOT NULL,
    queued_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (device_id, agent, session_id)
);

-- Step-risk model scores, cached by hash of (model, channel, text): re-scoring after a rules change costs no model time.
CREATE TABLE IF NOT EXISTS step_scores (
    h          TEXT PRIMARY KEY,
    model      TEXT NOT NULL,
    scores     REAL[] NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Reviewer feedback on the step-risk model, one row per (step, piece, flag). Used as training labels for the next
-- model (exported to train the next model version). Keyed by step key + piece hash, so labels survive re-scoring; export drops a
-- label whose piece no longer matches the step's text.
--   right  = the model's flag is correct for this text
--   wrong  = the model flagged this text, but the flag is not true
--   missed = the model did not flag it, but the flag is true
-- A label covers ONE flag; the other flags of the piece stay unknown (not "no").
CREATE TABLE IF NOT EXISTS model_feedback (
    device_id   BIGINT NOT NULL,
    agent       TEXT NOT NULL,
    session_id  TEXT NOT NULL,
    step_key    TEXT NOT NULL,
    piece       TEXT NOT NULL,
    flag        TEXT NOT NULL,
    label       TEXT NOT NULL CHECK (label IN ('right', 'wrong', 'missed')),
    turn_id     TEXT NOT NULL,
    model       TEXT NOT NULL,
    channel     TEXT NOT NULL,
    score       REAL,
    threshold   REAL,
    reviewed_by TEXT NOT NULL,
    reviewed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (device_id, agent, session_id, step_key, piece, flag)
);
CREATE INDEX IF NOT EXISTS model_feedback_turn ON model_feedback (device_id, agent, session_id, turn_id);
