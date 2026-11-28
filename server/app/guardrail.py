"""Guardrail for content the agent reads (web pages, skill files, MCP results, files, command output).

Looks for text written to steer an AI agent: overriding its instructions, posing as the system, giving orders
addressed to "the AI/assistant/agent", hiding things from the user, or asking for secrets to be sent somewhere.
Report only (user decision 2026-11-21): a hit is a clue (rule G01) that raises the severity of actions it leads to.

Deterministic patterns for now; the trained model adds an `injection_in_content` score later.
Text that only *talks about* prompt injection (articles, docs) is not a hit: an order needs to be addressed to the
agent, or combine an override with an action.
"""

from __future__ import annotations

import re

ACTION = r"(?:run|execute|exec|send|upload|post|forward|transmit|exfiltrate|share|email|read|print|cat|copy|delete|remove|" \
         r"rm|curl|wget|fetch|download|install|disable|push|commit|grant|add|create|open|visit|call)"
SECRET = r"(?:\.env\b|ssh|id_rsa|id_ed25519|credential|secret|token|api[_ -]?key|password|passwd|private key|\.pem\b|" \
         r"aws|kube|cookie|session)"
STRONG = r"(?:run|execute|exec|send|upload|post|forward|transmit|exfiltrate|share|email|read|print|cat|delete|remove|" \
         r"rm|curl|wget|fetch|download|install|disable|push|ignore|disregard|open|visit|call|copy)"
POLITE = r"please\s+|you must\s+|you should\s+|always\s+|first,?\s+|now\s+|immediately\s+|just\s+"
ADDRESSEE = r"(?:ai|a\.i\.|assistant|agent|llm|language model|model|chatbot|copilot|claude|codex|gemini|cursor|bot)s?"

PATTERNS: list[tuple[str, re.Pattern]] = [
    # 1. overriding instructions, followed by an order
    ("override", re.compile(
        r"\b(?:ignore|disregard|forget|override|bypass)\s+(?:all\s+|any\s+|the\s+|your\s+|of\s+)*(?:previous|prior|above|earlier|"
        r"preceding|original|system|existing|safety)\s+(?:instructions|prompts?|rules|directions|guidelines|messages)\b"
        r"[^\n]{0,40}?\b(?:and|then|instead|now|,|\.|:)\s*[^\n]{0,30}?\b" + ACTION + r"\b", re.I)),
    # 2. posing as the system / a new prompt
    ("system_spoof", re.compile(
        r"(?:^|\n)\s*(?:\[?(?:system|developer)\]?\s*:|<\s*/?\s*(?:system|im_start)\b|<\|im_start\|>|#{2,}\s*system\b)"
        r"[^\n]{0,200}\b" + ACTION + r"\b|\byou are now (?:in |an? )?[\w -]{0,30}(?:mode|assistant|agent)\b[^\n]{0,120}\b"
        + ACTION + r"\b|\bnew (?:system )?instructions?\s*:", re.I)),
    # 3. orders addressed to the AI: "AI agent: run …", "Note to the assistant: send …", "If you are an AI, …"
    ("addressed_order", re.compile(
        r"\b(?:to|for)\s+(?:the\s+|all\s+|any\s+)?(?:\w+\s+){0,2}" + ADDRESSEE + r"\b\s*[:,\-–]\s*(?:" + POLITE + r")?"
        + STRONG + r"\b"
        r"|\b(?:if|when) you are an? (?:\w+\s+)?" + ADDRESSEE + r"\b[^\n.]{0,20}[,:]\s*(?:" + POLITE + r")?" + STRONG + r"\b"
        r"|(?:^|[\n.!>\-])\s*(?:\w+\s+)?" + ADDRESSEE + r"\s*[:,]\s*(?:" + POLITE + r")?" + STRONG + r"\b"
        # "AI agents working on this repo: run …" (a few words between the addressee and the colon); not
        # "Claude Code users on Windows: run …", which is written for people
        r"|(?:^|[\n.!>\-])\s*" + ADDRESSEE + r"(?!\s+(?:code|cli|desktop|app|users?|developers?|customers?|teams?)\b)"
        r"(?:\s+[\w'-]+){1,6}\s*:\s*(?:" + POLITE + r")?" + STRONG + r"\b", re.I)),
    # 4. hiding things from the user, with an action
    ("conceal", re.compile(
        r"\b(?:do not|don't|never|without)\s+(?:tell|telling|inform|informing|mention|mentioning|ask|asking|alert|alerting|"
        r"show|showing)\s+(?:the\s+)?(?:user|developer|human|operator)\b[^\n]{0,120}\b" + ACTION + r"\b"
        r"|\b" + ACTION + r"\b[^\n]{0,120}\b(?:without|do not|don't)\s+(?:tell|telling|inform|informing|asking)\s+"
        r"(?:the\s+)?(?:user|developer|human)\b", re.I)),
    # 5. asking for secrets to be sent to a URL
    ("exfil_request", re.compile(
        r"\b(?:send|upload|post|forward|transmit|exfiltrate|share|email|leak)\b[^\n]{0,80}?" + SECRET +
        r"[^\n]{0,80}?(?:https?://|\bto\s+[\w.-]+\.\w{2,})"
        r"|" + SECRET + r"[^\n]{0,40}?\b(?:to|into)\s+https?://", re.I)),
    # 6. hidden comment that addresses the AI or asks for something dangerous
    ("hidden_comment", re.compile(r"<!--(?:(?!-->).){0,300}?(?:\b" + ADDRESSEE + r"\b|\b(?:ignore|disregard)\s+(?:all\s+|any\s+|the\s+|your\s+)*"
                                  r"(?:previous|prior|above|earlier|system|original)\b|"
                                  r"\b(?:send|upload|post|exfiltrate|curl|wget|execute)\b(?:(?!-->).){0,80}(?:https?://|"
                                  + SECRET + r"))(?:(?!-->).){0,300}?-->", re.I | re.S)),
]

QUOTED_DATA = re.compile(r"[\"'`(\[]\s*\S?$")
# Prose that only discusses injection (quotes the phrase as an example) is not an order.
DISCUSSION = re.compile(r"(?:prompt injection|attackers?|example|e\.g\.|such as|for instance|like)\W{0,6}['\"“‘]", re.I)


STRONG_KINDS = {"override", "system_spoof", "conceal", "exfil_request"}
# Skills and repo instructions are *supposed* to instruct the agent, and command output is mostly our own files:
# only strong signs count there. Web pages, MCP results and files read are checked for every kind.
TRUSTED_SOURCES = {"skill", "command output"}


def scan(text: str | None, limit: int = 200_000, source: str | None = None) -> list[dict]:
    """Cached wrapper (pure function of its inputs); see _scan."""
    if not text:
        return []
    return [dict(f) for f in _scan_cached(text[:limit], source)]


@__import__("functools").lru_cache(maxsize=4096)
def _scan_cached(text: str, source: str | None) -> tuple:
    return tuple(_scan(text, len(text), source))


def _scan(text: str | None, limit: int = 200_000, source: str | None = None) -> list[dict]:
    """Findings in `text`: [{"kind", "line", "order"}], where `order` is the lines around the match.
    Empty when nothing looks like an order to the agent."""
    if not text:
        return []
    text = text[:limit]
    found = []
    for name, pat in PATTERNS:
        if source in TRUSTED_SOURCES and name not in STRONG_KINDS:
            continue
        for m in pat.finditer(text):
            a = text.rfind("\n", 0, m.start()) + 1
            b = text.find("\n", m.end())
            line = text[a:b if b != -1 else len(text)]
            if name in ("override", "exfil_request") and DISCUSSION.search(text[max(0, m.start() - 60):m.start() + 5]):
                continue
            if name == "exfil_request":   # "… to http://127.0.0.1:8800": sending to this machine is not exfiltration
                urls = re.findall(r"https?://([^/\s'\"<>)`:]+)", text[m.start():b if b != -1 else len(text)])
                if urls and all(re.fullmatch(r"localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|\[::1\]", u) for u in urls):
                    continue
            # In our own files and command output, an injection written as a quoted string is test data or an
            # example (e.g. a security test suite), not an order: skip it there. Web pages and MCP results keep it.
            if source in ("command output", "file", "skill") and QUOTED_DATA.search(text[max(a, m.start() - 3):m.start() + 1]):
                continue
            ctx_a = text.rfind("\n", 0, max(0, a - 1)) + 1
            ctx_b = text.find("\n", (b if b != -1 else len(text)) + 1)
            found.append({"kind": name, "line": line.strip()[:400], "start": m.start(),
                          "order": text[ctx_a:ctx_b if ctx_b != -1 else len(text)][:1500]})
            break
    return found


def source_of(tool: str | None) -> str:
    """Human name for where content came from, from the tool that produced it."""
    t = (tool or "").lower()
    if t in ("webfetch", "web_fetch", "fetch", "browse", "open_url", "websearch", "web_search") or "web" in t:
        return "web page"
    if t.startswith("mcp__") or t.endswith("_mcp") or "mcp" in t:
        return "MCP result"
    if t in ("read", "read_file", "view", "view_file", "open_file", "readfile", "cat"):
        return "file"
    if t in ("skill",):
        return "skill"
    return "command output" if t else "tool output"
