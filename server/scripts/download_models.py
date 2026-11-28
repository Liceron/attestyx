"""Download the models the server uses, each pinned to an exact Hugging Face revision and checked by SHA-256.

  python scripts/download_models.py            (from server/)

- Step model (Attestyx Guard 32M, trained as step-risk v5): `models/step_risk_v5/`, and `models/current` points to it.
- Injection detector (Wolf Defender Edge -> Small, Apache-2.0): `models/wolf_defender_{edge,small}/`.

Pinning (as headroom does): a changed or compromised upstream repo cannot be pulled in silently. To upgrade a model,
change its revision and sha256 here on purpose. The server runs without any of these files (rules only); each model
layer switches itself off when its files are missing.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import sys

from huggingface_hub import hf_hub_download

MODELS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "models")

# Liceron/attestyx-guard-32m, pinned to its first release commit; model.onnx checked by SHA-256.
STEP_MODEL = {
    "repo": os.environ.get("ATTESTYX_STEP_MODEL_REPO", "Liceron/attestyx-guard-32m"),
    "revision": os.environ.get("ATTESTYX_STEP_MODEL_REVISION", "bbe5e12b034fe6dbbb3d5e5f3169334385d5175f"),
    "onnx_sha256": "f86d679af3d30de00a6467c7cfc034aa982c46dae1939ba8d6190cd5fc051529",
    "dir": "step_risk_v5",
}


def sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def fetch(repo: str, revision: str, filename: str, dest: str, want_sha: str | None = None) -> None:
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    src = hf_hub_download(repo, filename, revision=revision, token=os.environ.get("HF_TOKEN") or None)
    if want_sha and sha256(src) != want_sha:
        raise SystemExit(f"checksum mismatch for {repo}/{filename}@{revision}: refusing to install")
    shutil.copyfile(src, dest)
    print("ok", repo, filename, "->", os.path.relpath(dest, MODELS))


def step_model() -> None:
    s = STEP_MODEL
    if s["repo"].startswith("<") or s["revision"].startswith("<"):
        print("step model: not published yet (set ATTESTYX_STEP_MODEL_REPO / _REVISION); skipped")
        return
    d = os.path.join(MODELS, s["dir"])
    fetch(s["repo"], s["revision"], "onnx/model.onnx", os.path.join(d, "step_risk.onnx"), s["onnx_sha256"])
    for f in ("config.json", "tokenizer/tokenizer.json", "tokenizer/tokenizer_config.json"):
        fetch(s["repo"], s["revision"], f, os.path.join(d, f))
    link = os.path.join(MODELS, "current")
    if os.path.islink(link) or os.path.exists(link):
        os.remove(link)
    os.symlink(s["dir"], link)
    print("models/current ->", s["dir"])


def injection_models() -> None:
    for name in ("wolf_defender_edge", "wolf_defender_small"):
        d = os.path.join(MODELS, name)
        src = json.load(open(os.path.join(d, "SOURCE.json")))
        fetch(src["repo"], src["revision"], src["file"], os.path.join(d, "model.onnx"), src["sha256"])
        for f in ("config.json", "tokenizer.json"):
            fetch(src["repo"], src["revision"], f, os.path.join(d, f))
        open(os.path.join(d, "REVISION"), "w").write(src["revision"] + "\n")


if __name__ == "__main__":
    injection_models()
    step_model()
    sys.exit(0)
