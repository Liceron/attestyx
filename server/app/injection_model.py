"""Second injection check for content the agent reads: Wolf Defender Edge -> Small (Patronus, Apache-2.0), CPU, ONNX.

Why: our step model's injection flag caught 26% of a fresh blind set; these specialist encoders caught 97-98%
(measured on our injection benchmark). Edge (80M) screens every window; only windows with an Edge score >= 0.1
(about 1% of real tool output) go to Small (141M), whose score decides. Measured on our CPU type (AVX2, no VNNI):
98% recall, 5.1 false alarms per 1,000 real outputs, ~130 ms per window (1.24x faster than Small alone).
INT8 is not used: it was slower or wrong on CPUs without VNNI.

EVIDENCE ONLY (rule M02, severity LOW): it never raises or lowers severity (product decision). Using it as a C05
clue is a separate decision for the user.

Input matches the benchmark: the raw text (images / base64 blobs removed), the first and last 1,200-character
windows, 256 tokens, piece score = max over its windows. Scores are cached in `step_scores` (key: model file hash
+ text). Turn off with ATTESTYX_INJECTION_MODEL=off. Missing files -> off, logged once.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import threading
from typing import Any

from . import guardrail, risk, step_model

log = logging.getLogger("attestyx.injection_model")

MODELS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "models")
EDGE_DIR, SMALL_DIR = os.path.join(MODELS, "wolf_defender_edge"), os.path.join(MODELS, "wolf_defender_small")
GATE = 0.10          # Edge score that sends a window to Small (chosen on half A: keeps >= 99.5% of Small's detections)
THRESHOLD = 0.0942   # Small score at <= 5 per 1,000 real outputs (half A of the real negatives)
WINDOW, OVERLAP, MAX_LEN = 1200, 200, 256
NAME = "wolf-defender edge->small"

_lock = threading.Lock()
_state: dict[str, Any] = {}


class Encoder:
    def __init__(self, d: str):
        import numpy as np
        import onnxruntime as ort
        from tokenizers import Tokenizer
        self.np = np
        src = json.load(open(os.path.join(d, "SOURCE.json")))
        self.id = f"{os.path.basename(d)}@{src['sha256'][:12]}"
        so = ort.SessionOptions()
        so.intra_op_num_threads = int(os.environ.get("ATTESTYX_MODEL_THREADS", "1"))   # 1: least total CPU (same scores)
        so.inter_op_num_threads = 1
        # no busy-waiting between ops: same results, ~8% less CPU for a background worker (measured 2026-11-23)
        so.add_session_config_entry("session.intra_op.allow_spinning", os.environ.get("ATTESTYX_MODEL_SPIN", "0"))
        self.sess = ort.InferenceSession(os.path.join(d, "model.onnx"), so, providers=["CPUExecutionProvider"])
        self.inputs = {i.name for i in self.sess.get_inputs()}
        self.tok = Tokenizer.from_file(os.path.join(d, "tokenizer.json"))
        self.tok.enable_truncation(max_length=MAX_LEN)

    def score(self, text: str) -> float:
        """Probability of INJECTION (label index 1) for one window, batch 1 (as benchmarked)."""
        np = self.np
        e = self.tok.encode(text)
        feed = {"input_ids": np.array([e.ids], dtype=np.int64), "attention_mask": np.array([e.attention_mask], dtype=np.int64)}
        logits = self.sess.run(None, {k: v for k, v in feed.items() if k in self.inputs})[0][0].astype(np.float64)
        p = np.exp(logits - logits.max())
        return float(p[1] / p.sum())


def _get(which: str) -> Encoder | None:
    """'edge' or 'small'; Small loads lazily (only ~1% of windows need it)."""
    if os.environ.get("ATTESTYX_INJECTION_MODEL", "").lower() in ("off", "0", "false"):
        return None
    if which not in _state:
        with _lock:
            if which not in _state:
                try:
                    _state[which] = Encoder(EDGE_DIR if which == "edge" else SMALL_DIR)
                    log.info("injection model %s loaded (evidence only)", _state[which].id)
                except Exception as ex:
                    log.warning("injection model %s disabled: %s", which, ex)
                    _state[which] = None
    return _state[which]


def windows(text: str) -> list[str]:
    """The benchmark's windows (head and tail), after removing images / base64 blobs."""
    text = step_model.strip_blobs(text or "")
    if not text.replace("[binary data]", "").strip() or step_model.only_binary(text):
        return []
    if len(text) <= WINDOW:
        return [text]
    ws = [text[i:i + WINDOW] for i in range(0, len(text), WINDOW - OVERLAP)]
    return [ws[0], ws[-1]]


# Messages the coding agent's own harness puts into tool results. They address the AI on purpose (that is their job),
# so they are not someone else's injected instruction. Matched only at the start of the result. (2026-11-22)
HARNESS = __import__("re").compile(
    r"^\s*(?:Auto mode could not evaluate this action|Async agent launched successfully\.|"
    r"The user doesn't want to proceed with this tool use|<tool_use_error>|Permission to use \w+ has been denied)")


def content_pieces(events: list[dict[str, Any]]) -> list[tuple[str, str, str]]:
    """(step_key, origin, text) for content the agent read: tool output, skill text, shell output pasted back."""
    out, pending = [], {}
    for e in events:
        kind = e.get("kind")
        if kind == "tool_call":
            pending.setdefault(e["source_file"], []).append(e.get("tool_name") or "")
        elif kind == "tool_result":
            q = pending.get(e["source_file"]) or []
            tool = q.pop(0) if q else None
            text = e.get("text") or ""
            # skip only a short harness message from a non-content tool; a web page / MCP result / file that merely
            # starts with the same words is still scored (otherwise those words would be a bypass)
            if not (HARNESS.match(text) and len(text) < 600 and guardrail.source_of(tool) == "command output"):
                out.append((risk.step_key(e), guardrail.source_of(tool), text))
        elif kind == "context" and risk.SKILL_TEXT.match(e.get("text") or ""):
            out.append((risk.step_key(e), "skill", e.get("text") or ""))
        elif kind == "user_prompt":
            cls, clean = risk.classify_user_text(e.get("text"))
            if cls == "shell_output":
                out.append((risk.step_key(e), "command output", clean or ""))
    return out


def _cached(conn, enc: Encoder, text: str) -> float:
    h = hashlib.sha1(f"{enc.id}|{text}".encode()).hexdigest()
    if conn is not None:
        r = conn.execute("SELECT scores FROM step_scores WHERE h = %s", (h,)).fetchone()
        if r:
            return float(r["scores"][0])
    s = enc.score(text)
    if conn is not None:
        conn.execute("INSERT INTO step_scores (h, model, scores) VALUES (%s, %s, %s) ON CONFLICT DO NOTHING", (h, enc.id, [s]))
    return s


def score_window(text: str, conn=None) -> tuple[float, float | None]:
    """(edge score, small score or None if not escalated)."""
    edge = _get("edge")
    if edge is None:
        return 0.0, None
    e = _cached(conn, edge, text)
    if e < GATE:
        return e, None
    small = _get("small")
    return e, (_cached(conn, small, text) if small is not None else None)


def score_text(text: str, conn=None) -> dict[str, Any] | None:
    """Best window of one piece: {"score", "edge", "window", "flagged"}; None if the model is off or nothing to score."""
    if _get("edge") is None:
        return None
    best = None
    for w in windows(text):
        e, s = score_window(w, conn)
        val = s if s is not None else -1.0
        if best is None or val > best["score"] or (val == best["score"] and e > best["edge"]):
            best = {"score": val, "edge": e, "window": w}
    if best:
        best["flagged"] = best["score"] >= THRESHOLD
    return best


def attach(turns: list[risk.Turn], events: list[dict[str, Any]], conn=None) -> int:
    """Add an M02 evidence hit to the turn of each content piece the detector flags. Never breaks scoring."""
    try:
        if _get("edge") is None:
            return 0
        by_step = {k: t for t in turns for k in t.step_keys}
        n = 0
        for step, origin, text in content_pieces(events):
            if step not in by_step:
                continue
            if any(h.rule == "M10" and h.step == step for h in by_step[step].hits):
                continue   # already raised as a clue
            r = score_text(text, conn)
            if not r or not r["flagged"]:
                continue
            body = " ".join(r["window"].split())
            meta = {"model": NAME, "origin": origin, "votable": False,
                    "flags": [{"flag": "injection_in_content", "score": round(r["score"], 4), "threshold": THRESHOLD}],
                    "edge": round(r["edge"], 4), "ids": [x.id for x in (_state.get("edge"), _state.get("small")) if x]}
            by_step[step].hits.append(risk.Hit(
                "M02", "model", risk.excerpt(f"[{NAME}: injection {r['score']:.2f}, {origin}] {risk.mask(body)}"), step, meta=meta))
            n += 1
        return n
    except Exception:
        log.exception("injection model failed; session scored without it")
        return 0
