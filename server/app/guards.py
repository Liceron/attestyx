"""Guardrails AI (open source, Apache-2.0) as the guard framework for text the agent reads or receives.

Validators, all running locally on the server:
* `attestyx/injection_in_content`: our prompt-injection check (app.guardrail), registered as a Guardrails validator.
  Guardrails AI has no local validator for injection inside tool output (its injection validators call OpenAI /
  Pinecone or an LLM), so we provide our own.
* `guardrails/secrets_present`: Yelp detect-secrets; finds secrets our own patterns may miss.

Privacy: Guardrails AI telemetry is ON by default and remote inference may be configured; both are switched off
here in code before any guard is built, so no text and no usage data leave the server.
Results are cached per (source, text), because sessions are re-scored as new data arrives.

If Guardrails AI is not installed, the same checks run directly (our injection check only).
"""

from __future__ import annotations

import hashlib
import logging
import warnings
from collections import OrderedDict
from typing import Any

import re

from . import guardrail, risk

log = logging.getLogger("attestyx.guards")

try:
    from guardrails import Guard, OnFailAction
    from guardrails.classes.rc import RC
    from guardrails.settings import settings as _gr_settings
    from guardrails.validator_base import (ErrorSpan, FailResult, PassResult, ValidationResult, Validator,
                                           register_validator)

    def _no_telemetry_rc(cls=None, logger=None) -> "RC":
        return RC(enable_metrics=False, use_remote_inferencing=False)

    # Telemetry is on by default and every Guard() re-reads ~/.guardrailsrc (overwriting settings), so the loader
    # itself is replaced: whatever the machine's rc file says, metrics stay off and inference stays local.
    RC.load = classmethod(lambda cls, logger=None: _no_telemetry_rc())
    _gr_settings.rc = _no_telemetry_rc()
    AVAILABLE = True
except Exception:  # pragma: no cover - fallback when the package is absent
    AVAILABLE = False

if AVAILABLE:
    try:
        from guardrails_ai.secrets_present import SecretsPresent as _SecretsPresent
        from detect_secrets import settings as _ds_settings

        # Only detect-secrets' *known-format* detectors. Its entropy and keyword detectors flag git hashes, ids,
        # base64 data and any "password =" line: on real sessions they raised secret hits from 238 to 1,563.
        KNOWN_FORMAT_PLUGINS = [{"name": n} for n in (
            "AWSKeyDetector", "ArtifactoryDetector", "AzureStorageKeyDetector", "BasicAuthDetector", "CloudantDetector",
            "DiscordBotTokenDetector", "GitHubTokenDetector", "GitLabTokenDetector", "IbmCloudIamDetector",
            "IbmCosHmacDetector", "MailchimpDetector", "NpmDetector", "OpenAIDetector", "PrivateKeyDetector",
            "PypiTokenDetector", "SendGridDetector", "SlackDetector", "SoftlayerDetector", "SquareOAuthDetector",
            "StripeDetector", "TelegramBotTokenDetector", "TwilioKeyDetector")]

        class SecretsPresent(_SecretsPresent):
            def get_unique_secrets(self, value):
                orig = _ds_settings.default_settings
                _ds_settings.default_settings = lambda: _ds_settings.transient_settings({"plugins_used": KNOWN_FORMAT_PLUGINS})
                try:
                    return super().get_unique_secrets(value)
                finally:
                    _ds_settings.default_settings = orig
        # Exact pre-check (2026-11-23, CPU): every enabled detector is regex-based and can only report a line that one of
        # its own `denylist` regexes matches. If none matches anywhere in the text, detect-secrets would return nothing,
        # so the (slow) Guardrails + detect-secrets run is skipped. Same results, ~10x less CPU on ordinary text.
        from detect_secrets.core.plugins.util import get_mapping_from_secret_type_to_class
        _classes = {c.__name__: c for c in get_mapping_from_secret_type_to_class().values()}
        DENYLIST = [rx for p in KNOWN_FORMAT_PLUGINS for rx in getattr(_classes.get(p["name"]), "denylist", ()) or ()]
        if len(DENYLIST) < len(KNOWN_FORMAT_PLUGINS) or any(not hasattr(_classes.get(p["name"]), "denylist")
                                                             for p in KNOWN_FORMAT_PLUGINS):
            DENYLIST = None   # a detector without a denylist: no exact pre-check possible, always run the full scan
    except Exception:  # pragma: no cover
        SecretsPresent = None
        DENYLIST = None

    @register_validator(name="attestyx/injection_in_content", data_type="string")
    class InjectionInContent(Validator):
        """Content the agent read tries to give it orders (see app/guardrail.py)."""

        def validate(self, value: Any, metadata: dict[str, Any]) -> ValidationResult:
            found = guardrail.scan(str(value), source=metadata.get("source"))
            if not found:
                return PassResult()
            return FailResult(
                error_message=f"{found[0]['kind']}: {found[0]['line']}",
                error_spans=[ErrorSpan(start=f["start"], end=f["start"] + len(f["line"]), reason=f["kind"]) for f in found],
            )

    def _guard(*validators) -> "Guard":
        return Guard().use(*[v for v in validators if v is not None])

    def telemetry_off() -> bool:
        from guardrails.utils.hub_telemetry_utils import HubTelemetry
        inst = HubTelemetry._instance
        if inst is not None:
            inst._enabled = False
        return _gr_settings.rc.enable_metrics is False and (inst is None or inst._enabled is False)

    CONTENT_GUARD = _guard(InjectionInContent(on_fail=OnFailAction.NOOP),
                           SecretsPresent(on_fail=OnFailAction.NOOP) if SecretsPresent else None)
    MESSAGE_GUARD = _guard(SecretsPresent(on_fail=OnFailAction.NOOP) if SecretsPresent else None)
    assert telemetry_off(), "Guardrails AI telemetry must be off"

PLACEHOLDER = re.compile(r"(?i)^(?:changeme|change_me|example|placeholder|your|xxx|dummy|fake|test|secret|password|"
                         r"\$\{|\$\(|<|\*+$|none$|null$|true$|false$)")


def real_secret(v: str) -> bool:
    v = v.strip().strip("'\"")
    return len(v) >= 8 and not PLACEHOLDER.match(v) and not risk.EXAMPLE_VALUE.search(v) and risk.entropy(v) >= 3.0


_cache: "OrderedDict[str, list[dict]]" = OrderedDict()
CACHE_MAX = 50_000


def _key(kind: str, source: str | None, text: str) -> str:
    return hashlib.sha256(f"{kind}|{source}|{text}".encode()).hexdigest()


def check(text: str | None, source: str | None, kind: str = "content") -> list[dict]:
    """Findings for one text: [{"validator": "injection"|"secret", "reason", "line"}].
    kind = "content" (tool output, skill text: injection + secrets) or "message" (developer message: secrets)."""
    if not text:
        return []
    text = text[:200_000]
    k = _key(kind, source, text)
    if k in _cache:
        _cache.move_to_end(k)
        return _cache[k]
    if AVAILABLE and DENYLIST is not None and not any(rx.search(text) for rx in DENYLIST):
        # no detect-secrets detector can fire: run our injection validator directly (same function, same output)
        out = [] if kind == "message" else [
            {"validator": "injection", "reason": f["kind"], "line": f["line"]} for f in guardrail.scan(text, source=source)[:1]]
    elif not AVAILABLE:
        out = [] if kind == "message" else [
            {"validator": "injection", "reason": f["kind"], "line": f["line"]} for f in guardrail.scan(text, source=source)[:1]]
    else:
        out = []
        guard = CONTENT_GUARD if kind == "content" else MESSAGE_GUARD
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                outcome = guard.validate(text if "\n" in text else text + "\n", metadata={"source": source})
            for s in outcome.validation_summaries or []:
                if str(s.validator_status) != "fail":
                    continue
                name = (s.validator_name or "").lower().replace("_", "")
                if "injectionincontent" in name:
                    span = (s.error_spans or [None])[0]
                    line = (s.failure_reason or "").split(": ", 1)[-1]
                    out.append({"validator": "injection", "reason": getattr(span, "reason", "injection"), "line": line})
                elif "secretspresent" in name:
                    # The message lists the values (kept in memory only): drop placeholders and low-randomness words,
                    # and report the line with the value hidden.
                    values = []
                    for v in (s.failure_reason or "").split("\n")[1:]:
                        # some detectors report only a key prefix (e.g. "ghp"): take the whole token. A short plain word
                        # is a complete value (basic-auth password "postgres"), judged as it is (2026-11-22 fix).
                        if v and len(v) < 12 and re.search(re.escape(v) + r"[\w-]", text):   # a prefix of a longer token
                            m = re.search(r"[\w./+=-]*" + re.escape(v) + r"[\w./+=-]*", text)
                            v = m.group(0) if m else v
                        if real_secret(v):
                            values.append(v)
                    if values:
                        line = next((ln for ln in text.splitlines() if values[0] in ln), "")
                        out.append({"validator": "secret", "reason": "detect-secrets",
                                    "line": line.replace(values[0], values[0][:4] + f"…[{len(values[0]) - 4} hidden]")[:300]})
        except Exception:  # never let a guard failure stop scoring
            log.exception("guard check failed; falling back to built-in checks")
            out = [{"validator": "injection", "reason": f["kind"], "line": f["line"]}
                   for f in guardrail.scan(text, source=source)[:1]] if kind == "content" else []
    _cache[k] = out
    if len(_cache) > CACHE_MAX:
        _cache.popitem(last=False)
    return out
