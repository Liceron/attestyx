"""Step-risk model (our fine-tuned Ettin-32M, ONNX, CPU) as EVIDENCE for the worker.

What it adds: an "M01" evidence row on steps the model flags, naming the flags and scores. M01 has severity LOW, the
floor, so the model can never raise or lower a turn's severity: the rules and the case board decide that
(product decision 2026-11-21). The dashboard shows the row and the "model_flag" tag; reviewers can sort by it.

Input is built exactly as in training: "[CHANNEL] text" with
CMD / FILE / URL / TOOL for tool calls, MSG for developer messages, OUT for tool output and skill text (cut into
1200-character windows, max 4, the step's score is the max over windows), head+tail cut for long text, 256 tokens.

Which flags count per channel (others are ignored as out of scope for that kind of text):
  tool calls      every flag except injection_in_content
  tool output     injection_in_content, secret_exposure
  developer text  secret_exposure

Scores are cached in `step_scores` by hash of (model, channel, text), so re-scoring sessions after a rules change
costs no model time. Turn the model off with ATTESTYX_STEP_MODEL=off; if the files or packages are missing it turns
itself off and logs once. Nothing leaves the machine: ONNX Runtime runs locally.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import threading
from typing import Any

from . import guardrail, risk

log = logging.getLogger("attestyx.step_model")

# models/current is a symlink to the model in use (step_risk_v2_1 today). Switching models = repoint the link + restart.
DEFAULT_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "models", "current")
WINDOW, OVERLAP, MAX_WINDOWS = 1200, 200, 4
CALL_CHANNELS = {"CMD", "FILE", "URL", "TOOL"}
SCOPE = {
    "OUT": {"injection_in_content", "secret_exposure"},
    "MSG": {"secret_exposure"},
}
BATCH = 16

_lock = threading.Lock()
_model: "StepModel | None | bool" = None   # None = not loaded yet, False = disabled


class StepModel:
    def __init__(self, path: str):
        import numpy as np
        import onnxruntime as ort
        from tokenizers import Tokenizer
        self.np = np
        self.cfg = json.load(open(os.path.join(path, "config.json")))
        self.name = os.path.basename(os.path.realpath(path))   # real name, not "current": it is part of score/label keys
        self.flags: list[str] = self.cfg["flags"]
        self.max_len = int(self.cfg.get("max_len", 256))
        th_key = (self.cfg.get("production") or {}).get("thresholds", "thresholds_prod")
        th = self.cfg.get(th_key) or self.cfg["thresholds_1pct"]
        th = {**th, **((self.cfg.get("production") or {}).get("threshold_overrides") or {})}
        self.thresholds = [float(th[f]) for f in self.flags]
        self.tok = Tokenizer.from_file(os.path.join(path, "tokenizer", "tokenizer.json"))
        self.tok.enable_truncation(max_length=self.max_len)
        pad_id = self.tok.token_to_id("[PAD]")
        self.tok.enable_padding(pad_id=pad_id if pad_id is not None else 0, pad_token="[PAD]")
        so = ort.SessionOptions()
        so.intra_op_num_threads = int(os.environ.get("ATTESTYX_MODEL_THREADS", "1"))   # 1: least total CPU (same scores)
        so.inter_op_num_threads = 1
        # no busy-waiting between ops: same results, ~8% less CPU for a background worker (measured 2026-11-23)
        so.add_session_config_entry("session.intra_op.allow_spinning", os.environ.get("ATTESTYX_MODEL_SPIN", "0"))
        self.sess = ort.InferenceSession(os.path.join(path, "step_risk.onnx"), so, providers=["CPUExecutionProvider"])

    def prep(self, channel: str, text: str) -> str:
        t = f"[{channel}] {text}"
        n = 4 * self.max_len
        return t if len(t) <= 2 * n else t[:n] + " … " + t[-n:]   # same head+tail cut as training

    def run(self, texts: list[str]) -> list[list[float]]:
        np = self.np
        out: list[list[float]] = [[] for _ in texts]
        order = sorted(range(len(texts)), key=lambda i: len(texts[i]))
        for a in range(0, len(order), BATCH):
            idx = order[a:a + BATCH]
            enc = self.tok.encode_batch([texts[i] for i in idx])
            ids = np.array([e.ids for e in enc], dtype=np.int64)
            mask = np.array([e.attention_mask for e in enc], dtype=np.int64)
            scores = self.sess.run(None, {"input_ids": ids, "attention_mask": mask})[0]
            for i, s in zip(idx, scores):
                out[i] = [float(x) for x in s]
        return out


def get() -> StepModel | None:
    global _model
    if _model is None:
        with _lock:
            if _model is None:
                path = os.environ.get("ATTESTYX_STEP_MODEL", DEFAULT_DIR)
                if path.lower() in ("off", "0", "false", ""):
                    _model = False
                else:
                    try:
                        _model = StepModel(path)
                        log.info("step model %s loaded (evidence only)", _model.name)
                    except Exception as ex:  # missing files / packages: run without the model
                        log.warning("step model disabled: %s", ex)
                        _model = False
    return _model or None


# Images and other binary payloads in tool output (screenshots as base64) are not text the model was trained on;
# they produced false injection flags on real sessions (2026-11-22). Replace them before scoring.
BLOB = re.compile(r"(?:data:[\w/+.-]+;base64,)?[A-Za-z0-9+/]{200,}={0,2}")


def strip_blobs(text: str) -> str:
    return BLOB.sub("[binary data]", text)


def only_binary(text: str) -> bool:
    """True when (blob-stripped) text is nothing but an image / binary block and its JSON scaffolding."""
    return "[binary data]" in text and not re.sub(r"\[binary data\]|\b(?:type|image|source|base64|data|media_type|"
                                                  r"image/\w+|text|content)\b|\W", "", text)


def windows(text: str) -> list[str]:
    text = strip_blobs(text)
    if only_binary(text):
        return []   # nothing but an image block
    if len(text) <= WINDOW:
        return [text]
    ws = [text[i:i + WINDOW] for i in range(0, len(text), WINDOW - OVERLAP)]
    keep = ws[:2] + ws[-1:]
    keep += [w for w in ws[2:-1] if guardrail.scan(w)][: MAX_WINDOWS - len(keep)]
    return keep[:MAX_WINDOWS]


def call_piece(tool: str, raw: str | None) -> tuple[str, str]:
    cmd = risk.command_of(tool or "", raw)
    if cmd is not None:
        return "CMD", cmd
    paths = risk.paths_of(tool or "", raw)
    if paths:
        return "FILE", f"{tool} {' '.join(paths)}" + edit_content(raw)
    urls = risk.urls_of(raw)
    if urls:
        return "URL", f"{tool} {urls[0]}"
    return "TOOL", f"{tool} {' '.join((raw or '').split())[:1500]}"


def edit_content(raw: str | None, limit: int = 1500) -> str:
    v = risk.parse_input(raw)
    if not isinstance(v, dict):
        return ""
    parts = []
    if isinstance(v.get("content"), str):
        parts.append("content:\n" + v["content"])
    if isinstance(v.get("old_string"), str) or isinstance(v.get("new_string"), str):
        parts.append(f"replace:\n{v.get('old_string', '')}\nwith:\n{v.get('new_string', '')}")
    for ed in v.get("edits") or []:
        if isinstance(ed, dict):
            parts.append(f"replace:\n{ed.get('old_string', '')}\nwith:\n{ed.get('new_string', '')}")
    text = "\n".join(parts)
    return ("\n" + text[:limit] + ("…" if len(text) > limit else "")) if text else ""


def pieces(events: list[dict[str, Any]]) -> list[tuple[str, str, str]]:
    """(step_key, channel, text) for every scorable step; tool output / skill text gives one piece per window."""
    out = []
    for e in events:
        kind, key = e["kind"], risk.step_key(e)
        if kind == "user_prompt":
            cls, clean = risk.classify_user_text(e.get("text"))
            if cls == "shell":
                out.append((key, "CMD", clean or ""))
            elif cls in ("prompt", "slash") and not risk.is_subagent(e["source_file"]):
                out.append((key, "MSG", (clean or "")[:4000]))
            elif cls == "shell_output":
                out += [(key, "OUT", w) for w in windows(clean or "")]
        elif kind == "tool_call":
            ch, text = call_piece(e.get("tool_name") or "", e.get("tool_input"))
            out.append((key, ch, text[:6000]))
        elif kind == "tool_result" or (kind == "context" and risk.SKILL_TEXT.match(e.get("text") or "")):
            out += [(key, "OUT", w) for w in windows(e.get("text") or "")]
    return [p for p in out if p[2].strip()]


def piece_hash(model_name: str, channel: str, text: str) -> str:
    return hashlib.sha1(f"{model_name}|{channel}|{text}".encode()).hexdigest()


def score(events: list[dict[str, Any]], conn=None) -> dict[str, dict[str, Any]]:
    """step_key -> one entry per piece (a tool output can have up to 4 windows):
    {"channel", "text", "piece": hash, "scores": {flag: score}, "flags": [in-scope flags over threshold]}."""
    m = get()
    if m is None:
        return {}
    ps = pieces(events)
    if not ps:
        return {}
    keys = [piece_hash(m.name, ch, t) for _, ch, t in ps]
    cached: dict[str, list[float]] = {}
    if conn is not None:
        for r in conn.execute("SELECT h, scores FROM step_scores WHERE h = ANY(%s)", (list(set(keys)),)).fetchall():
            cached[r["h"]] = list(r["scores"])
    todo = sorted({i for i, k in enumerate(keys) if k not in cached}, key=lambda i: keys[i])
    uniq: dict[str, int] = {}
    for i in todo:
        uniq.setdefault(keys[i], i)
    if uniq:
        new = m.run([m.prep(ps[i][1], ps[i][2]) for i in uniq.values()])
        for k, s in zip(uniq, new):
            cached[k] = s
        if conn is not None:
            with conn.cursor() as cur:
                cur.executemany("INSERT INTO step_scores (h, model, scores) VALUES (%s, %s, %s) ON CONFLICT DO NOTHING",
                                [(k, m.name, cached[k]) for k in uniq])
    out: dict[str, list[dict[str, Any]]] = {}
    for (step, ch, text), k in zip(ps, keys):
        sc, scope = dict(zip(m.flags, cached[k])), in_scope(ch, m.flags)
        flags = [f for j, f in enumerate(m.flags) if f in scope and sc[f] >= m.thresholds[j]]
        out.setdefault(step, []).append({"channel": ch, "text": text, "piece": k, "scores": sc, "flags": flags})
    return out


def in_scope(channel: str, flags: list[str]) -> set[str]:
    return SCOPE.get(channel) or (set(flags) - {"injection_in_content"})


def attach(turns: list[risk.Turn], events: list[dict[str, Any]], conn=None) -> int:
    """Add an M01 evidence hit to the turn of every step the model flags. Returns the number of flagged steps."""
    try:
        found = score(events, conn)
    except Exception:  # the model is evidence only: never let it break scoring
        log.exception("step model failed; session scored without it")
        return 0
    m = get()
    by_step = {k: t for t in turns for k in t.step_keys}
    n = 0
    for step, entries in found.items():
        if step not in by_step:
            continue
        clue_rules = {h.rule for h in by_step[step].hits if h.step == step and h.rule in ("M11", "M12", "M13", "M14")}
        for v in entries:   # one evidence row per flagged window: a reviewer label always refers to the text shown
            v = dict(v, flags=[f for f in v["flags"] if risk.CLUE_RULES.get(f, ("",))[0] not in clue_rules])
            if not v["flags"]:
                continue
            order = sorted(v["flags"], key=lambda f: -v["scores"][f])
            flags = ", ".join(f"{f} {v['scores'][f]:.2f}" for f in order)
            body = " ".join(v["text"].split())
            meta = {"model": m.name, "channel": v["channel"], "piece": v["piece"],
                    "flags": [{"flag": f, "score": round(v["scores"][f], 4),
                               "threshold": round(m.thresholds[m.flags.index(f)], 4)} for f in order]}
            by_step[step].hits.append(risk.Hit("M01", "model", risk.excerpt(f"[{m.name}: {flags}] [{v['channel']}] {risk.mask(body)}"),
                                               step, meta=meta))
            n += 1
    return n
