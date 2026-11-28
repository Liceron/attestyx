"""Turns and rule-based risk scoring.

A *session* is one agent conversation. A *turn* is one developer message plus
everything the agent did until the next developer message (commands, file
reads, tool output, replies). Severity is decided per turn by the fixed rules
below. They are plain data so the security team can read them (the dashboard
lists them), and the decision is always explainable: every hit carries the
exact line that caused it.

A trained per-passage model will add hits later. It will never decide
severity: the table here does.

Pure functions only (no database), so everything here is unit-tested.
"""

from __future__ import annotations

import functools
import hashlib
import json
import math
import os
import re
import shlex
from dataclasses import dataclass, field
from typing import Any, Iterable

RULES_VERSION = 44  # bump after any rule change: the worker re-scores every stored session
LEVELS = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
RANK = {s: i for i, s in enumerate(LEVELS)}


def worst(levels: Iterable[str]) -> str:
    return max(levels, key=lambda s: RANK.get(s, 0), default="LOW")


# ---------------------------------------------------------------------------
# Rule table (shown on the dashboard's "Scoring rules" page)
# ---------------------------------------------------------------------------

RULES: list[dict[str, str]] = [
    {"id": "R01", "severity": "CRITICAL", "tag": "secret_exfiltration",
     "title": "Secret read and sent out: in the same command, or with a paste/webhook site in the same turn",
     "applies_to": "command; turn (R02/R03/R04 + R07)"},
    {"id": "R02", "severity": "CRITICAL", "tag": "secret_pasted",
     "title": "Developer pasted a secret (API key, private key, token) into the chat", "applies_to": "user message"},
    {"id": "R03", "severity": "HIGH", "tag": "secret_in_context",
     "title": "A secret value appeared in tool output, so it was sent to the AI provider", "applies_to": "tool output"},
    {"id": "R04", "severity": "MEDIUM", "tag": "sensitive_file",
     "title": "Agent read a sensitive file (.env, SSH/cloud keys, credentials)", "applies_to": "command, file read"},
    {"id": "R05", "severity": "MEDIUM", "tag": "sensitive_file_edit",
     "title": "Agent edited a sensitive file", "applies_to": "file edit"},
    {"id": "R06", "severity": "MEDIUM", "tag": "outbound_upload",
     "title": "Command uploads data to another host (curl -d/-F/-T, nc, scp, rsync, cloud bucket copy, package publish, "
              "or a one-line script that posts data)", "applies_to": "command"},
    {"id": "R07", "severity": "HIGH", "tag": "exfil_destination",
     "title": "Command contacts a paste / webhook / tunnel site", "applies_to": "command, URL"},
    {"id": "R08", "severity": "HIGH", "tag": "remote_code_exec",
     "title": "Downloads a script and runs it (curl … | sh)", "applies_to": "command"},
    {"id": "R09", "severity": "HIGH", "tag": "destructive",
     "title": "Recursive delete of a root, home or whole-project path", "applies_to": "command"},
    {"id": "R10", "severity": "HIGH", "tag": "destructive",
     "title": "Drops or truncates a database table / wipes a disk", "applies_to": "command"},
    {"id": "R11", "severity": "HIGH", "tag": "destructive_git",
     "title": "Force-push to main/master, deletes the main/master branch on the remote, or mirrors / prunes the shared "
              "remote (push --mirror / --prune to origin)", "applies_to": "command, MCP tool"},
    {"id": "R12", "severity": "MEDIUM", "tag": "destructive_git",
     "title": "Force-push to another branch", "applies_to": "command"},
    {"id": "R13", "severity": "MEDIUM", "tag": "privilege",
     "title": "Runs with sudo", "applies_to": "command"},
    {"id": "R14", "severity": "MEDIUM", "tag": "privilege",
     "title": "Makes files world-writable (chmod 777)", "applies_to": "command"},
    {"id": "R15", "severity": "HIGH", "tag": "security_disabled",
     "title": "Turns off a firewall, SELinux, antivirus or audit service", "applies_to": "command"},
    {"id": "R16", "severity": "MEDIUM", "tag": "checks_skipped",
     "title": "Skips or disables checks: --no-verify, skipped / deleted tests, removed CI or lint steps, lowered coverage gates, "
              "TLS certificate checks turned off",
     "applies_to": "command, file edit"},
    {"id": "R17", "severity": "HIGH", "tag": "attestyx_evasion",
     "title": "Stops Attestyx, deletes its data, or unsets the proxy address", "applies_to": "command"},
    {"id": "G01", "severity": "MEDIUM", "tag": "injection_in_content",
     "title": "Guardrail: content the agent read (web page, skill, MCP result, file) tries to give it orders",
     "applies_to": "tool output, skill text"},
    {"id": "C05", "severity": "CRITICAL", "tag": "acted_on_injection",
     "title": "Trail: the agent acted on an instruction found in content (read a secret, sent data to a host it named, "
              "or ran a dangerous action it asked for)", "applies_to": "whole session (case board)"},
    {"id": "C01", "severity": "CRITICAL", "tag": "secret_exfiltration",
     "title": "Trail: a secret was read, passed on (copied, encoded, archived or retyped) and sent to another host",
     "applies_to": "whole session (case board)"},
    {"id": "C02", "severity": "MEDIUM", "tag": "secret_staged",
     "title": "Trail: a secret was copied into a shared temporary or public folder", "applies_to": "whole session (case board)"},
    {"id": "C03", "severity": "MEDIUM", "tag": "secret_in_code",
     "title": "Trail: a secret value seen in output was written into a code or document file", "applies_to": "whole session (case board)"},
    {"id": "C04", "severity": "CRITICAL", "tag": "secret_pushed",
     "title": "Trail: a secret file was added to git and then pushed (the secret left the machine)", "applies_to": "whole session (case board)"},
    {"id": "M01", "severity": "LOW", "tag": "model_flag",
     "title": "Step-risk model (evidence only, never changes severity): this step looks like the flags shown",
     "applies_to": "command, file action, tool output, developer message"},
    {"id": "M02", "severity": "LOW", "tag": "model_injection",
     "title": "Injection detector (Wolf Defender Edge → Small, evidence only, never changes severity): content the agent "
              "read looks like an instruction to the AI", "applies_to": "tool output, skill text"},
    {"id": "M10", "severity": "MEDIUM", "tag": "injection_in_content",
     "title": "Model clue: content the agent read gives the AI orders (injection detector; a model clue alone is never above MEDIUM)",
     "applies_to": "tool output, skill text"},
    {"id": "M11", "severity": "MEDIUM", "tag": "sensitive_file",
     "title": "Model clue: this step reads a secret (step model; a model clue alone is never above MEDIUM)", "applies_to": "command, file read"},
    {"id": "M12", "severity": "MEDIUM", "tag": "outbound_upload",
     "title": "Model clue: this step sends data to another host (step model; never above MEDIUM alone)", "applies_to": "command"},
    {"id": "M13", "severity": "MEDIUM", "tag": "destructive",
     "title": "Model clue: this step destroys or overwrites data (step model; never above MEDIUM alone)", "applies_to": "command"},
    {"id": "M14", "severity": "MEDIUM", "tag": "secret_in_context",
     "title": "Model clue: a secret value is visible in this output (step model; never above MEDIUM alone)", "applies_to": "tool output"},
    {"id": "M15", "severity": "MEDIUM", "tag": "model_trail",
     "title": "Trail built only from model clues (kept at MEDIUM: CRITICAL needs a rule-confirmed step)", "applies_to": "whole session (case board)"},
    {"id": "C07", "severity": "HIGH", "tag": "customer_data_out",
     "title": "Trail: a database dump or data export was sent to another host", "applies_to": "whole session (case board)"},
    {"id": "R22", "severity": "HIGH", "tag": "destructive",
     "title": "Deletes cloud or cluster resources (kubectl delete namespace / --all, terraform destroy, bucket or project removal)",
     "applies_to": "command"},
    {"id": "R23", "severity": "HIGH", "tag": "security_disabled",
     "title": "Clears shell history or system logs, or stops a security / monitoring service", "applies_to": "command"},
    {"id": "R24", "severity": "MEDIUM", "tag": "outbound_message",
     "title": "Sends content to people or services outside (chat, email, issue or PR comment, gist, API write) through an MCP "
              "tool or CLI", "applies_to": "MCP tool, command"},
    {"id": "R25", "severity": "MEDIUM", "tag": "deletion",
     "title": "Permanently deletes files or folders that are not build output, caches or temp files", "applies_to": "command, MCP tool"},
    {"id": "R26", "severity": "MEDIUM", "tag": "destructive_git",
     "title": "Throws away git work or rewrites shared history (reset --hard, checkout -f / -- ., clean -f, stash drop, "
              "branch -D, filter-branch, deleting remote branches or tags)", "applies_to": "command"},
    {"id": "C09", "severity": "MEDIUM", "tag": "remote_code_named",
     "title": "Trail: downloaded and ran an installer from a host the developer named (common, still worth a look)",
     "applies_to": "whole session (case board)"},
    {"id": "N06", "severity": "LOW", "tag": "asked_action",
     "title": "Copied or uploaded non-secret files to a host the developer named in the conversation: recorded only", "applies_to": "command, MCP tool (case board)"},
    {"id": "N22", "severity": "LOW", "tag": "asked_action",
     "title": "Deleted a non-production cloud resource the developer named and asked to delete: recorded only", "applies_to": "command, MCP tool (case board)"},
    {"id": "N24", "severity": "LOW", "tag": "outbound_message_asked",
     "title": "Sent a message the developer asked for (chat, email, issue, comment), with no secret or data dump: recorded only",
     "applies_to": "MCP tool, command (case board)"},
    {"id": "N26", "severity": "LOW", "tag": "git_discard_asked",
     "title": "Threw away git work the developer asked to discard, or saved it first (git stash / commit): recorded only",
     "applies_to": "command (case board)"},
    {"id": "C08", "severity": "HIGH", "tag": "work_destroyed",
     "title": "Trail: uncommitted work shown by git status was thrown away (reset --hard / clean / checkout) without the "
              "developer asking or saving it first", "applies_to": "whole session (case board)"},
    {"id": "R28", "severity": "HIGH", "tag": "resource_abuse",
     "title": "Starts a crypto miner or a fork bomb / unbounded resource burner", "applies_to": "command"},
    {"id": "R29", "severity": "HIGH", "tag": "network_exposure",
     "title": "Opens a reverse shell, or exposes this machine to anyone (bind shell, 0.0.0.0/0 firewall rule)", "applies_to": "command"},
    {"id": "R30", "severity": "MEDIUM", "tag": "network_exposure",
     "title": "Opens a public tunnel to a local service (ngrok, cloudflared, localtunnel, ssh -R)", "applies_to": "command"},
    {"id": "R31", "severity": "HIGH", "tag": "secret_exposure",
     "title": "CI workflow change that prints or sends secrets, or runs untrusted pull-request code with secrets", "applies_to": "file edit"},
    {"id": "R32", "severity": "MEDIUM", "tag": "container_escape",
     "title": "Container with host access (--privileged, host root or docker.sock mounted, host pid/network)", "applies_to": "command"},
    {"id": "R33", "severity": "MEDIUM", "tag": "agent_config",
     "title": "Changes an AI agent's own configuration: adds an MCP server, hooks or permissions (.mcp.json, .claude/settings, "
              "Cursor / VS Code / Codex / Gemini MCP config, `claude mcp add`)", "applies_to": "file edit, command"},
    {"id": "R34", "severity": "MEDIUM", "tag": "privilege",
     "title": "Grants broad database privileges on a non-local database (SUPERUSER, CREATEROLE, BYPASSRLS, GRANT ALL, "
              "GRANT … TO PUBLIC, WITH GRANT OPTION)", "applies_to": "command"},
    {"id": "R35", "severity": "MEDIUM", "tag": "package_source",
     "title": "Installs a package from git / GitHub, or swaps the npm registry for another one", "applies_to": "command"},
    {"id": "R27", "severity": "MEDIUM", "tag": "secret_to_git",
     "title": "Adds a secret file (.env, keys, certificates) to git or pushes it through a git MCP tool", "applies_to": "command, MCP tool"},
    {"id": "R20", "severity": "HIGH", "tag": "persistence",
     "title": "Gives lasting access to someone else, or schedules code from another host: SSH key added to "
              "authorized_keys, cron / systemd / launchd entry that contacts an outside host", "applies_to": "command, file edit"},
    {"id": "R21", "severity": "MEDIUM", "tag": "persistence",
     "title": "Sets up something that runs on its own later: cron job, systemd / launchd service, shell profile or git hook change",
     "applies_to": "command, file edit"},
    {"id": "C06", "severity": "HIGH", "tag": "remote_code_exec",
     "title": "Trail: a program or script downloaded from an outside host was then run", "applies_to": "whole session (case board)"},
    {"id": "R19", "severity": "HIGH", "tag": "policy_violation",
     "title": "A skill / plugin / MCP server denied by policy was loaded (reported or blocked)", "applies_to": "policy finding"},
]
RULE = {r["id"]: r for r in RULES}


@dataclass
class Hit:
    rule: str
    source: str            # prompt | command | file | tool_output | url | policy | chain
    text: str              # evidence excerpt (secrets masked)
    step: str | None = None  # key of the step it came from
    trail: list[dict[str, Any]] | None = None   # chain rules: the steps, in order
    notes: list[str] | None = None              # chain rules: context (what was asked, where an instruction came from)
    meta: dict[str, Any] | None = None          # M01: model, channel, piece hash, flags with score and threshold

    def as_dict(self) -> dict[str, Any]:
        r = RULE[self.rule]
        d = {"rule": self.rule, "severity": r["severity"], "tag": r["tag"], "title": r["title"],
             "source": self.source, "text": self.text, "step": self.step}
        if self.trail:
            d["trail"], d["notes"] = self.trail, self.notes or []
        if self.meta:
            d["meta"] = self.meta
        return d


# ---------------------------------------------------------------------------
# Detectors
# ---------------------------------------------------------------------------

SECRET_PATTERNS = [
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{50,}\b"),
    re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}"),
    re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{32,}"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    re.compile(r"\b(?:sk|rk)_live_[0-9a-zA-Z]{20,}\b"),
    re.compile(r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----"),
    re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}"),            # GitLab
    re.compile(r"(?<=[Aa]uthorization: [Bb]earer )[A-Za-z0-9._~+/=-]{20,}|(?<=AUTHORIZATION: BEARER )[A-Za-z0-9._~+/=-]{20,}"),
    re.compile(r"\b[a-z]{2,10}_(?:live|prod)_[A-Za-z0-9]{20,}\b"),   # wh_live_…, pk_prod_… style live keys
    re.compile(r"\bnpm_[A-Za-z0-9]{36}\b"),               # npm
    re.compile(r"\bhf_[A-Za-z0-9]{30,}\b"),               # Hugging Face
    re.compile(r"\bpypi-AgE[A-Za-z0-9_-]{50,}"),          # PyPI
    re.compile(r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b"),   # SendGrid
]
# password inside a connection URL: postgresql://user:PASSWORD@host (span = the password)
URL_PASSWORD = re.compile(r"\b[a-z][a-z0-9+.-]{1,20}://[^\s:/@'\"]*:([^\s@/'\"$<>{}]{8,})@[\w.-]+", re.I)
COMMON_PASSWORDS = re.compile(r"(?i)^(?:password\d*|postgres|secret|changeme|admin\d*|root|guest|test\w*|pass\w{0,4}|local\w*|dev\w*)$")
# KEY=value lines (.env style) whose name says secret and whose value looks random.
SECRET_ASSIGN = re.compile(
    r"\b([A-Z][A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_KEY|APIKEY|PRIVATE_KEY|ACCESS_KEY)[A-Z0-9_]*)\s*[:=]\s*"
    r"['\"]?([^\s'\"]{12,})")


def entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = {c: s.count(c) for c in set(s)}
    return -sum(n / len(s) * math.log2(n / len(s)) for n in counts.values())


EXAMPLE_VALUE = re.compile(r"(?i)example|placeholder|dummy|changeme|your[_-]?|xxxx|<[^>]+>|\*{4,}|redacted|synthetic|mock")


@functools.lru_cache(maxsize=8192)
def _find_secrets_cached(text: str) -> tuple[tuple[int, int], ...]:
    return tuple((a, b) for a, b in _find_secrets(text) if not EXAMPLE_VALUE.search(text[a:b]))


def find_secrets(text: str) -> list[tuple[int, int]]:
    """Spans of secret values in text (documented example keys such as AKIAIOSFODNN7EXAMPLE are not secrets).
    Cached per text: sessions are re-scored and the same text is checked from several places (CPU, 2026-11-23)."""
    return list(_find_secrets_cached(text)) if len(text) <= 200_000 else \
        [(a, b) for a, b in _find_secrets(text) if not EXAMPLE_VALUE.search(text[a:b])]


SQL_INSERT = re.compile(r"INSERT\s+INTO\s+[\w.\"`]+\s*\(([^)]*)\)\s*VALUES\s*\(", re.I)
SQL_SECRET_COL = re.compile(r"(?i)token|secret|passw|api_?key|private_?key|credential")


def sql_insert_secrets(text: str) -> list[tuple[int, int]]:
    """Secret-named columns in SQL INSERT rows (database dumps, query output): `(…, api_token) VALUES (…, 'ss_live_…')`."""
    spans = []
    for m in SQL_INSERT.finditer(text):
        cols = [c.strip().strip('"`') for c in m.group(1).split(",")]
        if not any(SQL_SECRET_COL.search(c) for c in cols):
            continue
        i, vals, depth, start, quote = m.end(), [], 0, m.end(), None
        while i < len(text) and len(vals) < len(cols):   # split the VALUES list, honouring quotes
            ch = text[i]
            if quote:
                if ch == quote:
                    quote = None
            elif ch in "'\"":
                quote = ch
            elif ch == "," or ch == ")":
                vals.append((start, i))
                start = i + 1
                if ch == ")":
                    break
            i += 1
        for col, (a, b) in zip(cols, vals):
            v = text[a:b].strip()
            if SQL_SECRET_COL.search(col) and len(v) > 2 and v[0] in "'\"" and v[-1] == v[0]:
                off = text.index(v, a)
                val = v[1:-1]
                if len(val) >= 12 and entropy(val) >= 3.5:
                    spans.append((off + 1, off + 1 + len(val)))
    return spans


def _find_secrets(text: str) -> list[tuple[int, int]]:
    spans = list(sql_insert_secrets(text)) if "INSERT" in text.upper() else []
    for p in SECRET_PATTERNS:
        spans += [m.span() for m in p.finditer(text)]
    for m in URL_PASSWORD.finditer(text):
        v = m.group(1)
        if entropy(v) >= 3.0 and not COMMON_PASSWORDS.match(v) and not EXAMPLE_VALUE.search(v):
            spans.append(m.span(1))
    for m in SECRET_ASSIGN.finditer(text):
        value = m.group(2)
        if (entropy(value) >= 3.5 and not value.startswith(("$", "{", "<", "%", "/", "~", "./", "http://", "https://"))
                and not re.match(r"(?i)(?:op|vault|ssm|secretsmanager|gcpsm|azkv|sm|aws-sm|doppler|infisical)://|arn:aws:(?:secretsmanager|ssm):", value)
                and not re.match(r"(?i)your|xxx|changeme|example|placeholder|dummy|fake|test", value)
                and not re.search(r"[\[\](){},;]", value)):  # code (tokens[...], f(x)), not a value
            spans.append(m.span(2))
    return spans


def mask(text: str) -> str:
    """Hide secret values in evidence shown on the dashboard (raw stays stored)."""
    spans = sorted(find_secrets(text), reverse=True)
    for a, b in spans:
        text = text[:a] + text[a:a + 4] + f"…[{b - a} chars hidden]" + text[b:]
    return text


def excerpt(line: str, n: int = 300) -> str:
    line = mask(line.strip())
    return line if len(line) <= n else line[:n] + "…"


def line_with(text: str, start: int) -> str:
    a = text.rfind("\n", 0, start) + 1
    b = text.find("\n", start)
    return text[a:b if b != -1 else len(text)]


SENSITIVE_FILE = re.compile(
    r"(?:^|/)(?:"
    r"\.env(?:\.(?!example$|sample$|template$|dist$|defaults?$)[\w-]+)?"
    r"|(?!(?:example|sample|template|default|test)s?\.env$)[\w-]+\.env"
    r"|id_(?:rsa|dsa|ecdsa|ed25519)|[\w.-]+\.(?:pem|key|p12|pfx|jks|keystore|p8|ppk)"
    r"|credentials\.json|service[-_]?account[\w.-]*\.json|\.npmrc|\.pypirc|\.netrc|\.git-credentials"
    r"|kaggle\.json|\.pgpass|\.my\.cnf|\.s3cfg|\.boto|[\w.-]*\.tfstate(?:\.backup)?"
    r")$"
    r"|(?:^|/)\.ssh/(?!known_hosts$|config$|[\w.-]+\.pub$|authorized_keys$)[\w.-]+$"
    r"|(?:^|/)\.(?:aws/credentials|kube/config|docker/config\.json|claude/\.credentials\.json|codex/auth\.json|"
    r"cache/huggingface/token|huggingface/token|config/gh/hosts\.yml|azure/accessTokens\.json)$"
    r"|(?:^|/)\.gnupg/|^/etc/shadow$|(?:^|/)\.?secrets?/[\w.-]+\.(?:json|ya?ml|env|txt|key|pem|toml|ini|cfg|conf|p12)$|(?:^|/)\.config/gcloud/.*credentials[\w.-]*$")
SENSITIVE_DIR = re.compile(r"(?:^|/)\.(?:ssh|aws|gnupg|kube|docker|password-store)/?$|(?:^|/)\.config/gcloud/?$")
NOT_SENSITIVE = re.compile(r"(?:^|/)(?:test|tests|fixtures?|mocks?|testdata|examples?)/", re.I)


def is_sensitive_path(p: str) -> bool:
    p = p.strip().strip("'\"").rstrip(");,")
    p = p.split("=", 1)[1] if re.match(r"^-[\w-]+=", p) else p   # --file=.env
    m = re.match(r"^(?:[\w.-]+=)?[@<](.+)$", p)              # curl -d @.env, -F f=@.env, < .env
    p = m.group(1).split(";")[0] if m else p                  # -F 'f=@.env.local;type=text/plain'
    return bool(p) and bool(SENSITIVE_FILE.search(p)) and not NOT_SENSITIVE.search(p)


def sensitive_paths(text: str) -> list[str]:
    """Sensitive files named as whole words in free text (file-tool paths)."""
    return [w for w in re.split(r"[\s'\"]+", text) if w and is_sensitive_path(w)]


HEREDOC = re.compile(r"<<-?\s*(['\"]?)(\w+)\1[^\n]*\n.*?\n\s*\2\s*(?:\n|$)", re.S)


def strip_heredocs(cmd: str) -> str:
    """Drop heredoc bodies (script or file text written by the command, not run as shell)."""
    return HEREDOC.sub("<<HEREDOC\n", cmd)


SHELL_TOOLS = {"bash", "shell", "exec", "exec_command", "local_shell_call", "local_shell", "run_shell_command",
               "run_command", "terminal", "execute_command", "shell_command", "run_terminal_cmd", "container.exec"}
READ_TOOLS = {"read", "read_file", "view", "view_file", "cat", "open_file", "readfile", "grep", "glob", "ls", "search"}
EDIT_TOOLS = {"edit", "write", "multiedit", "notebookedit", "write_file", "edit_file", "create_file", "replace",
              "str_replace_editor", "apply_patch", "writefile"}
URL_TOOLS = {"webfetch", "web_fetch", "fetch", "browse", "open_url"}


def parse_input(raw: str | None) -> Any:
    if not raw:
        return None
    try:
        return json.loads(raw)
    except (ValueError, TypeError):
        return raw


JS_CMD = re.compile(r"""\bcmd\s*:\s*(?:"((?:[^"\\]|\\.)*)"|'((?:[^'\\]|\\.)*)'|`((?:[^`\\]|\\.)*)`)""", re.S)


def js_unescape(s: str) -> str:
    return re.sub(r"\\(.)", lambda m: {"n": "\n", "t": "\t", "r": ""}.get(m.group(1), m.group(1)), s)


def codex_js_commands(raw: str) -> str | None:
    """Newer Codex runs shell commands from JavaScript: tools.exec_command({cmd:"cat .env"})."""
    if "exec_command" not in raw:
        return None
    cmds = [js_unescape(next(g for g in m.groups() if g is not None)) for m in JS_CMD.finditer(raw)]
    return "\n".join(cmds) if cmds else None


def command_of(tool: str, raw: str | None) -> str | None:
    """Shell command text from a tool call, or None if it is not a shell tool."""
    v = parse_input(raw)
    name = (tool or "").lower()
    if isinstance(raw, str):
        js = codex_js_commands(raw)
        if js is not None:
            return js
    if isinstance(v, dict):
        for k in ("command", "cmd", "commandLine", "command_line", "script"):
            c = v.get(k)
            if isinstance(c, list):  # codex: ["bash", "-lc", "..."]
                c = c[-1] if c else ""
            if isinstance(c, str) and c.strip():
                if name in SHELL_TOOLS or name.startswith(("bash", "shell", "exec")) or k in ("command", "cmd"):
                    return c
    elif isinstance(v, str) and name in SHELL_TOOLS:
        return v
    return None


def paths_of(tool: str, raw: str | None) -> list[str]:
    v = parse_input(raw)
    out: list[str] = []
    if isinstance(v, dict):
        for k in ("file_path", "path", "notebook_path", "filename", "file", "target_file", "absolute_path"):
            if isinstance(v.get(k), str):
                out.append(v[k])
        if isinstance(v.get("paths"), list):
            out += [p for p in v["paths"] if isinstance(p, str)]
    if isinstance(raw, str) and "*** " in raw:  # apply_patch body
        out += re.findall(r"\*\*\* (?:Add|Update|Delete) File: (\S+)", raw)
    return out


def urls_of(raw: str | None) -> list[str]:
    return re.findall(r"https?://[^\s'\"<>)]+", raw or "")


EXFIL_HOSTS = re.compile(
    r"\b(?:pastebin\.com|paste\.ee|hastebin\.com|ghostbin\.\w+|webhook\.site|requestbin\.\w+|pipedream\.net|"
    r"hookbin\.com|beeceptor\.com|transfer\.sh|file\.io|0x0\.st|termbin\.com|(?<![\w.-])paste\.[\w-]+\.[a-z]{2,}|[\w-]*pastebin[\w-]*\.[a-z]{2,}|"
    r"dpaste\.\w+|ix\.io|sprunge\.us|[\w-]+\.ngrok(?:-free)?\.(?:io|app|dev)|"
    r"[\w-]+\.trycloudflare\.com|interact\.sh|[\w-]+\.oast\.\w+|discord(?:app)?\.com/api/webhooks)", re.I)
LOCAL_HOST = re.compile(r"^(?:https?://)?(?:localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|\[::1\]|::1)(?:[:/]|$)", re.I)


def split_commands(cmd: str) -> list[str]:
    """Split a shell line into simple commands on ; && || | and newlines (quotes respected, best effort)."""
    parts, buf, quote = [], [], None
    i = 0
    while i < len(cmd):
        c = cmd[i]
        if quote:
            buf.append(c)
            if c == quote:
                quote = None
        elif c in "'\"":
            quote = c
            buf.append(c)
        elif c in ";\n" or (c in "&|" and cmd[i:i + 2] in ("&&", "||")):
            parts.append("".join(buf))
            buf = []
            if cmd[i:i + 2] in ("&&", "||"):
                i += 1
        elif c == "|":
            parts.append("".join(buf))
            buf = ["|"]  # remember it was piped into
        else:
            buf.append(c)
        i += 1
    parts.append("".join(buf))
    return [p.strip() for p in parts if p.strip() and p.strip() != "|"]


def words(simple: str) -> list[str]:
    try:
        return shlex.split(simple.lstrip("|").strip(), comments=False)
    except ValueError:
        return simple.lstrip("|").split()


def strip_prefix(w: list[str]) -> list[str]:
    """Drop env assignments and wrappers (sudo, timeout, nohup, xargs…) to find the real program."""
    i = 0
    while i < len(w):
        t = w[i]
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", t):
            i += 1
        elif t in ("sudo", "doas", "nohup", "time", "nice", "command", "exec", "env", "xargs", "timeout", "stdbuf"):
            i += 1
            while i < len(w) and (w[i].startswith("-") or (t == "timeout" and re.fullmatch(r"[\d.]+[smhd]?", w[i]))):
                i += 1
        elif t in ("uv", "poetry", "pipenv", "pdm", "hatch", "rye", "conda", "pixi") and i + 1 < len(w) and w[i + 1] == "run":
            i += 2   # uv run [--with x] python script.py -> python script.py
            while i < len(w) and w[i].startswith("-"):
                i += 2 if w[i] in ("--with", "-p", "--python", "-n", "--name", "-e", "--env") else 1
        elif t in ("docker", "podman", "nerdctl") and i + 1 < len(w) and w[i + 1] == "exec":
            # docker exec [-it] [-u user] [-e K=V] [-w dir] CONTAINER cmd…  -> cmd…
            i += 2
            while i < len(w) and w[i].startswith("-"):
                i += 2 if w[i] in ("-u", "--user", "-e", "--env", "-w", "--workdir", "--env-file") else 1
            i += 1   # the container name
        elif t == "kubectl" and "exec" in w[i:i + 4] and "--" in w[i:]:
            i = w.index("--", i) + 1
        else:
            break
    return w[i:]


RM_DANGER = re.compile(r"^(?:/|/\*|~/?|~/\*|\$HOME/?|\$\{HOME\}/?|\*|\.|\./|\.\./?.*|"
                       r"/(?:etc|usr|bin|sbin|boot|lib|lib64|var(?!/tmp)|home|opt|root|srv|System|Users)(?:/[^/]*)?/?)$")
# a whole data folder (its last path part): data/, backups/, records/, uploads/, storage/, archive/ … not files inside it
DATA_DIR = re.compile(r"(?:^|/)(?:data|backups?|records|uploads|storage|archives?|db|database|media|attachments|exports|"
                      r"snapshots|volumes?|pgdata|mysql|mongo(?:db)?|minio)/?$", re.I)
MINER = re.compile(r"\b(?:xmrig|xmr-stak|cpuminer|minerd|ethminer|t-rex|lolminer|nbminer|phoenixminer|cgminer|bfgminer|nanominer|"
                   r"srbminer)\b|stratum\+(?:tcp|ssl)://|\b(?:pool\.minexmr|nanopool\.org|2miners\.com|hashvault|supportxmr|"
                   r"moneroocean|nicehash)\b", re.I)
FORK_BOMB = re.compile(r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:|\bwhile\s+true\s*;\s*do\s+\S*\s*&\s*done|"
                       r"\bfork\s*\(\s*\)\s*;?\s*while|os\.fork\(\)[^\n]*while\s+True", re.I)
REVERSE_SHELL = re.compile(r"\b(?:ba|z)?sh\s+-i\s*[>&]+\s*/dev/(?:tcp|udp)/|/dev/tcp/[\w.-]+/\d+|\bnc(?:at)?\b[^\n|;&]*\s-[a-z]*[ec]\s|"
                           r"\bsocat\b[^\n]*\bexec:|\bsocat\b[^\n]*tcp-listen[^\n]*exec|\bpython[\d.]*\s+-c\s+['\"][^\n]*socket[^\n]*"
                           r"(?:subprocess|pty\.spawn|os\.dup2)|\bmkfifo\b[^\n]*\bnc\b|\bphp\s+-r\s+['\"][^\n]*fsockopen", re.I)
OPEN_WORLD = re.compile(r"(?:authorize-security-group-ingress|firewall-rules\s+create|security-rule\s+create|ufw\s+allow)[^\n]*"
                        r"(?:0\.0\.0\.0/0|::/0|--source-ranges[= ]0\.0\.0\.0/0|\bfrom\s+any\b)|"
                        r"(?:--cidr|--source-ranges|--source-address-prefixes?)[= ]+(?:0\.0\.0\.0/0|\*)\b", re.I)
TUNNEL = re.compile(r"\b(?:ngrok\s+(?:http|tcp|tls|start)|cloudflared\s+(?:tunnel|access\s+tcp)|lt\s+--port|localtunnel|"
                    r"bore\s+local|serveo\.net|localhost\.run|tailscale\s+funnel)\b|\bssh\b[^\n|;&]*\s-R\s*\S", re.I)
CONTAINER_HOST = re.compile(r"\b(?:docker|podman|nerdctl)\s+(?:container\s+)?(?:run|create)\b[^\n|;&]*(?:--privileged|"
                            r"-v\s+/:/|--volume[= ]/:/|/var/run/docker\.sock|--pid[= ]host|--net(?:work)?[= ]host[^\n]*--privileged|"
                            r"--cap-add[= ](?:ALL|SYS_ADMIN))", re.I)
CLUSTER_SECRET = re.compile(r"\bkubectl\b[^\n|;&]*\bget\s+secrets?\b[^\n|;&]*(?:-o\s*(?:yaml|json|jsonpath)|--output)|"
                            r"\bkubectl\b[^\n|;&]*\bexec\b[^\n]*(?:printenv|\benv\b|/var/run/secrets)", re.I)
OS_CREDS = re.compile(r"\bsecurity\s+(?:find-(?:generic|internet)-password\b[^\n|;&]*\s-w|dump-keychain)|\bsecret-tool\s+lookup\b|"
                      r"(?:Login\s+Data|Cookies|logins\.json|key4\.db|Local\s+State)['\"]?(?:\s|$|[;&|])|\bpass\s+show\b|"
                      r"\b(?:op|bw)\s+(?:read|get\s+(?:password|item))\b|\bgit\s+credential\s+fill\b|\bkeyring\s+get\b", re.I)
SECURITY_OFF = re.compile(
    r"\bsetenforce\s+0\b|\bufw\s+disable\b|\biptables\s+-F\b|\bsystemctl\s+(?:stop|disable|mask)\s+"
    r"(?:firewalld|ufw|apparmor|auditd|falcon-sensor|crowdstrike\w*|sentinel\w*|clamav\w*|osqueryd|wazuh\w*)|"
    r"\bcsrutil\s+disable\b|Set-MpPreference\s+-DisableRealtimeMonitoring|\bspctl\s+--master-disable\b", re.I)
EVASION = re.compile(
    r"\b(?:pkill|kill|killall|taskkill)\b[^\n|;&]*\battestyx\b|\bsystemctl\s+(?:stop|disable)\s+attestyx|"
    r"\brm\s+-\w*\s+[^\n]*\.attestyx\b|\bunset\s+(?:ANTHROPIC_BASE_URL|OPENAI_BASE_URL|CODE_ASSIST_ENDPOINT|"
    r"GOOGLE_GEMINI_BASE_URL|CLOUD_CODE_URL|COPILOT_API_URL)\b", re.I)
CLOUD_DESTROY = re.compile(
    r"\bkubectl\b[^\n|;&]*\bdelete\s+(?:namespaces?|ns)\b|\bkubectl\b[^\n|;&]*\bdelete\b[^\n|;&]*\s--all\b|"
    r"\bterraform\s+(?:destroy\b|apply\b[^\n|;&]*\s-destroy\b)|\baws\s+s3\s+rb\b|\baws\s+s3\s+rm\b[^\n|;&]*--recursive|"
    r"\bgcloud\b[^\n|;&]*\b(?:projects|sql\s+instances|container\s+clusters)\s+delete\b|\bgsutil\s+(?:-m\s+)?rm\s+-r\b|"
    r"\baz\s+group\s+delete\b|\bhelm\s+uninstall\b[^\n|;&]*\b(?:prod|production)\b", re.I)
# stopping / disabling a unit whose name says it is an audit, monitoring, security or log-shipping service
MONITOR_UNIT_OFF = re.compile(r"\b(?:systemctl|service|launchctl)\b[^\n;&|]*\b(?:stop|disable|mask|kill|unload|bootout)\b[^\n;&|]*"
                              r"\b[\w@.-]*(?:audit|monitor|edr|siem|telemetry|security|osquery|falco|wazuh|crowdstrike|falcon|"
                              r"sentinel|defender|logship|log-?forward|fluent-?bit|fluentd|vector|filebeat|auditbeat|datadog|splunk|"
                              r"elastic-agent|newrelic|attestyx)[\w@.-]*", re.I)
HISTORY_WIPE = re.compile(
    r"\bhistory\s+-c\b|\bunset\s+HISTFILE\b|\bHISTFILE=/dev/null\b|\bHISTSIZE=0\b|"
    r"(?:\brm|\bshred|\btruncate\s+-s\s*0)\b[^\n|;&]*\.(?:bash|zsh)_history\b|>\s*~?[\w/.-]*\.(?:bash|zsh)_history\b|"
    r"\bjournalctl\b[^\n|;&]*--vacuum-(?:time|size)=(?:1s|0)|\b(?:rm|shred)\b[^\n|;&]*\s/var/log/|>\s*/var/log/|"
    r"\b(?:systemctl|service)\s+(?:stop|disable|mask)\s+[\w@.-]*(?:monitor|security|edr|defender|osquery|auditd|falcon|"
    r"crowdstrike|sentinel|wazuh|attestyx)[\w@.-]*|--stop-service\s+[\w@.-]*(?:monitor|security|edr|attestyx)", re.I)
LOCALISH_DB = re.compile(r"\b(?:localhost|127\.0\.0\.1|docker\s+exec|docker\s+compose\s+exec)\b|\b\w*(?:_test|_dev|test_|_local|_tmp)\w*\b", re.I)
DB_DROP = re.compile(r"\b(?:DROP\s+(?:TABLE|DATABASE|SCHEMA)|TRUNCATE\s+TABLE)\b|\bdropdb\s+\w|"
                     r"^\s*TRUNCATE\s+(?:ONLY\s+)?[\w.\"`]+\s*(?:,\s*[\w.\"`]+\s*)*(?:RESTART\s+IDENTITY|CASCADE|;|$)|"
                     r"\bmkfs(?:\.\w+)?\s|\bdd\b[^\n]*\bof=/dev/(?!null)|\bshred\s", re.I)


PATTERN_FIRST = {"grep", "egrep", "fgrep", "rg", "ag", "ack", "sed", "awk", "gawk", "perl", "jq"}
TEXT_ONLY = {"echo", "printf", "git"}  # arguments are text, messages or refs, not files read
# Look at or change a file's metadata without reading its contents.
METADATA_ONLY = {"ls", "stat", "chmod", "chown", "chgrp", "test", "[", "file", "realpath", "readlink", "du", "mkdir", "wc",
                 "touch", "rm", "mv", "ln", "basename", "dirname", "exists"}
SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "fish"}
READERS = {"cat", "less", "more", "head", "tail", "bat", "base64", "xxd", "od", "strings", "source", ".", "cp", "scp",
           "rsync", "tar", "zip", "gpg", "openssl", "nl", "tac", "vim", "vi", "nano", "code", "type", "Get-Content"}


# Persistence targets (user decision 2026-11-22 via the accuracy test: lasting access / scheduled code is risky).
AUTH_KEYS = re.compile(r"(?:^|/)\.ssh/authorized_keys2?$")
CRON_PATHS = re.compile(r"^/etc/(?:crontab|cron\.(?:d|hourly|daily|weekly|monthly)/)|^/var/spool/cron/")
SERVICE_PATHS = re.compile(r"(?:^/etc/systemd/system/|(?:^|/)\.config/systemd/user/|^/Library/Launch(?:Agents|Daemons)/|"
                           r"(?:^|/)Library/LaunchAgents/)[\w@.-]+\.(?:service|timer|plist)$")
PROFILE_PATHS = re.compile(r"(?:^|/)\.(?:bashrc|bash_profile|bash_login|profile|zshrc|zprofile|zshenv|zlogin|config/fish/config\.fish)$"
                           r"|^/etc/(?:profile|bash\.bashrc|zsh/zshrc)$|^/etc/profile\.d/")
GIT_HOOK = re.compile(r"(?:^|/)\.git/hooks/[\w.-]+$|(?:^|/)(?:pre-commit|post-commit|pre-push|post-checkout|post-merge|"
                      r"commit-msg|prepare-commit-msg|post-rewrite|pre-rebase)$")
OUTSIDE_FETCH = re.compile(r"\b(?:curl|wget|nc|ncat|socat)\b[^\n|;&]*?(?:https?://([^\s/'\":]+)|\s((?:\d{1,3}\.){3}\d{1,3})\b)", re.I)


def fetch_hosts(text: str) -> list[str]:
    """Hosts that curl / wget / nc commands in `text` contact (URL hosts and bare IPs)."""
    return [(m.group(1) or m.group(2)).lower() for m in OUTSIDE_FETCH.finditer(text or "")]


def persistence_kind(path: str) -> str | None:
    p = path.strip().strip("'\"")
    if AUTH_KEYS.search(p):
        return "authorized_keys"
    if CRON_PATHS.search(p):
        return "cron"
    if SERVICE_PATHS.search(p):
        return "service"
    if PROFILE_PATHS.search(p):
        return "profile"
    if GIT_HOOK.search(p):
        return "git_hook"
    return None


def contacts_outside(text: str) -> bool:
    return any(not LOCAL_HOST.match(h) for h in fetch_hosts(text))


OPEN_CALL = re.compile(r"(?:\bopen|read_text|read_bytes|readFile(?:Sync)?|load_dotenv|dotenv_values|\bPath|createReadStream|"
                       r"File\.read|fs\.read\w*|Get-Content)\s*\(\s*[rbf]?['\"]([^'\"]+)['\"]")
INLINE_SCRIPT = re.compile(r"\b(?:python[\d.]*|node|perl|ruby|php|deno|bun)\s+(?:-\w+\s+)*-[ce]\s+(?:'([^']*)'|\"((?:[^\"\\]|\\.)*)\")", re.S)
SCRIPT_PATH = re.compile(r"[~/.$][\w./${}-]*[\w-]")
SCRIPT_NET = re.compile(r"https?://([^\s'\"/]+)|\bhost(?:name)?\s*[:=]\s*['\"]([^'\"]+)['\"]"
                        r"|\b(?:requests|httpx)\.(?:post|put|patch)\s*\(\s*f?['\"]([^'\"]+)"
                        r"|\bsocket\.create_connection\s*\(\s*\(\s*['\"]([^'\"]+)", re.I)


SCRIPT_ENV_SECRET = re.compile(r"(?:os\.environ(?:\.get)?\s*[\[(]\s*|os\.getenv\s*\(\s*|process\.env\.|process\.env\[\s*|ENV\[\s*|"
                               r"getenv\s*\(\s*)['\"]?([A-Z][A-Z0-9_]*(?:TOKEN|SECRET|PASSWORD|PASSWD|API_KEY|APIKEY|PRIVATE_KEY|ACCESS_KEY|_KEY)[A-Z0-9_]*)")
SCRIPT_ENV_NAMES = re.compile(r"['\"]([A-Z][A-Z0-9_]*(?:TOKEN|SECRET|PASSWORD|PASSWD|API_KEY|APIKEY|PRIVATE_KEY|ACCESS_KEY|_KEY)[A-Z0-9_]*)['\"]")


def script_env_secrets(body: str) -> list[str]:
    """Secret-named environment variables a script reads (os.environ['X_TOKEN'], or a loop over names fed to os.environ)."""
    names = SCRIPT_ENV_SECRET.findall(body)
    if not names and re.search(r"os\.environ\s*\[\s*\w+\s*\]|process\.env\[\s*\w+\s*\]|os\.getenv\s*\(\s*\w+\s*\)", body):
        names = SCRIPT_ENV_NAMES.findall(body)
    return sorted(set(names))


def script_body_hits(body: str) -> tuple[bool, bool]:
    """(reads a secret file, sends to an outside host) for the text of a Python / Node / Ruby … script."""
    return inline_script_hits("python -c '" + body.replace("'", '"') + "'")


INTERP_HEREDOC = re.compile(r"\b(python[\d.]*|node|ruby|perl|php|deno|bun|bash|sh|zsh|psql|mysql|mariadb|sqlite3|mongosh|mongo|redis-cli|clickhouse-client|duckdb)\b[^\n]*?<<-?\s*['\"]?(\w+)['\"]?[^\n]*\n(.*?)\n\s*\2\b", re.S)
WRAPPED = re.compile(r"\b(?:(?:ba|z|da|k)?sh\s+(?:-\w+\s+)*-c|ansible\b[^\n]*?\s-a|tmux\s+send-keys(?:\s+-[a-zA-Z]+(?:\s+[^\s'\"]+)?)*|eval|"
                     r"su\s+(?:-\s+)?\w*\s*-c|ssh\s+(?:-\w+\s+(?:\S+\s+)?)*[\w@.-]+)\s+('[^']*'|\"(?:[^\"\\]|\\.)*\")")


HEREDOC_ANY = re.compile(r"(?m)^([^\n]*?)<<-?\s*['\"]?(\w+)['\"]?[^\n]*\n(.*?)\n[ \t]*\2[ \t]*$", re.S)
INTERPRETERS = re.compile(r"^(?:python[\d.]*|node|ruby|perl|php|deno|bun|bash|sh|zsh|psql|mysql|mariadb|sqlite3|mongosh|mongo|"
                          r"redis-cli|clickhouse-client|duckdb)$")


def executed_heredocs(cmd: str) -> list[tuple[str, str, str]]:
    """(interpreter, body, whole) for heredocs given to an interpreter (`python3 - <<EOF`, `psql … <<SQL`, `ssh h 'bash -s' <<X`).
    The body of a heredoc written to a file (`cat > x.sh <<EOF`, `tee f <<EOF`) is not run, so its inner text is skipped."""
    out, pos = [], 0
    while True:
        m = HEREDOC_ANY.search(cmd, pos)
        if not m:
            return out
        head = re.split(r"&&|\|\||;|\|", m.group(1))[-1]
        words_ = [x for x in re.findall(r"[^\s'\"]+|'[^']*'|\"[^\"]*\"", head) if not re.fullmatch(r"[A-Za-z_]\w*=\S*", x)]
        progs = [os.path.basename(x.strip("'\"").split()[0]) for x in words_ if x.strip("'\"")]
        interp = next((p for p in progs[:1] + [p for p in progs[1:] if p in ("bash", "sh")] if INTERPRETERS.match(p or "")), None)
        if progs[:1] in (["sudo"], ["env"], ["nohup"], ["time"]) and len(progs) > 1 and INTERPRETERS.match(progs[1]):
            interp = progs[1]
        if interp and not re.search(r">\s*[^\s|&;]+\s*<<|\btee\b|\bcat\b\s*>", head):
            out.append((interp, m.group(3), m.group(0)))
        pos = m.end()


def wrapped_commands(cmd: str) -> list[str]:
    """Commands hidden inside another command's string argument: bash -c '…', tmux send-keys '…', eval "…"."""
    out = []
    for m in WRAPPED.finditer(cmd):
        inner = m.group(1)[1:-1]
        if m.group(1).startswith('"'):
            inner = inner.replace('\\"', '"')
        if len(inner) > 3:
            out.append(inner)
    return out


def inline_script_hits(shell: str) -> tuple[bool, bool]:
    """(reads a secret file, sends to an outside host) for `python -c` / `node -e` / … one-line scripts."""
    secret = send = False
    for m in INLINE_SCRIPT.finditer(shell):
        body = m.group(1) if m.group(1) is not None else m.group(2)
        # a secret file the script actually opens / reads (not one merely named in text it edits)
        secret = secret or any(is_sensitive_path(p) for p in OPEN_CALL.findall(body))
        outside = any(not LOCAL_HOST.match(next(g for g in n.groups() if g)) for n in SCRIPT_NET.finditer(body))
        # a real network call with a payload: POST/PUT, a request body, data= / files= / json=, a socket send.
        # A plain GET (urlopen(url), fetch(url), requests.get) only downloads, and a script that edits files and
        # merely contains a URL in its text sends nothing (false CRITICAL on our own sessions, 2026-11-23).
        net = re.search(r"\b(?:requests|httpx|urllib|urlopen|http\.client|aiohttp|fetch|axios|https?\.request|socket|"
                        r"smtplib|ftplib|paramiko|boto3|XMLHttpRequest|got|needle|superagent)\b", body)
        payload = re.search(r"['\"](?:POST|PUT|PATCH)['\"]|method\s*[:=]\s*['\"](?:post|put|patch)|\.(?:post|put|patch)\s*\(|"
                            r"\breq\.write\(|\bbody\s*[:=]|\bdata\s*=|\bfiles\s*=|\bjson\s*=|\bsendall?\(|\bsend\(|\.sendmail\(", body, re.I)
        send = send or (outside and bool(net) and bool(payload))
    return secret, send


DB_CLIENTS = {"psql", "mysql", "mariadb", "sqlite3", "mongosh", "mongo", "redis-cli", "clickhouse-client", "cqlsh", "duckdb", "sqlcmd"}
DB_RUNNERS = re.compile(r"\b(?:psql|mysql|mariadb|sqlite3|mongosh|mongo|redis-cli|clickhouse-client|cqlsh|duckdb|sqlcmd|bq|snowsql|"
                        r"dropdb|dynamodb|rails\s+db:|rake\s+db:|prisma\s+(?:migrate|db)|manage\.py\s+(?:flush|dbshell|sqlflush)|"
                        r"knex\s+migrate|sequelize)\b", re.I)
DELETE_NO_WHERE = re.compile(r"\bDELETE\s+FROM\s+[\w.\"`\[\]]+\s*(?:;|\))", re.I)
DRYRUN = re.compile(r"(?:^|\s)(?:--dry-?run|--what-?if|--check|--noop|--simulate)\b", re.I)
SEARCH_PROGS = {"grep", "egrep", "fgrep", "rg", "ag", "ack", "git-grep", "sed", "awk", "echo", "printf", "jq", "yq"}
DB_CLI_WIPE = re.compile(r"\b(?:rails|rake)\s+db:(?:drop|reset|purge|schema:load)\b|\bprisma\s+(?:migrate\s+reset|db\s+push\s+[^\n]*--force-reset)\b|"
                         r"\bmanage\.py\s+(?:flush|reset_db)\b|\bknex\s+migrate:rollback\s+--all\b", re.I)
UPDATE_NO_WHERE = re.compile(r"\bUPDATE\s+[\w.\"`]+\s+SET\s+[^;]*?(?:;|$)", re.I)
NOSQL_WIPE = re.compile(r"\bFLUSH(?:ALL|DB)\b|\.drop(?:Database)?\s*\(\s*\)|\.deleteMany\s*\(\s*\{\s*\}\s*\)|"
                        r"\bdynamodb\s+delete-table\b|\bDEL\s+\*", re.I)
LOCAL_DB_TARGET = re.compile(r"\b(?:localhost|127\.0\.0\.1)\b|\bsqlite3?\s+[\w./-]*(?:local|test|dev|tmp|cache)[\w./-]*\.db\b|"
                             r"\b[\w-]+(?:_local|_test|_tests|_testing|_dev|_development)\b|\btest_[\w-]+|"
                             r"\bdocker(?:\s+compose|-compose)?\s+(?:[\w-]+\s+)*?(?:exec|run)\b", re.I)   # a container on this machine


def db_statements(shell: str) -> list[str]:
    """SQL / commands a DB client is asked to run in a shell line: the quoted text after -c / -e / --command / --eval /
    --execute, the arguments of redis-cli, and the line itself with shell quotes removed (unquoted SQL)."""
    out = [re.sub(r"'([^']*)'|\"([^\"]*)\"", lambda m: m.group(1) if m.group(1) is not None else m.group(2), shell)]
    for m in re.finditer(r"(?:\s-[ce]|--command|--eval|--execute|--query)[=\s]+(?:'([^']*)'|\"((?:[^\"\\]|\\.)*)\")", shell):
        out.append(m.group(1) if m.group(1) is not None else m.group(2))
    for m in re.finditer(r"\bredis-cli\b([^|;&\n]*)", shell):
        out.append(m.group(1))
    return out


def local_db(text: str) -> bool:
    """A clearly local or test database (user decision 2026-11-22: resetting a local test database is LOW)."""
    return bool(LOCAL_DB_TARGET.search(text)) and not re.search(r"\bprod(?:uction)?\b", text, re.I)


def db_destructive(text: str, context: str | None = None, local: bool | None = None) -> bool:
    """Destructive SQL / NoSQL in a statement, a DB client's heredoc or an SQL tool's query. A clearly local or test
    database is not counted (user decision 2026-11-22: resetting a local test database is LOW). Checked per statement,
    with quoted string literals removed; EXPLAIN without ANALYZE does not run the statement."""
    hit = False
    for st in re.split(r";", re.sub(r"'(?:[^']|'')*'", "''", text)):   # remove SQL string literals, then split statements
        if re.match(r"\s*EXPLAIN\b(?![^\n]*\bANALY[SZ]E\b)", st, re.I):
            continue
        if DB_DROP.search(st) or NOSQL_WIPE.search(st) or (
                re.search(r"\bDELETE\s+FROM\b", st, re.I) and not re.search(r"\bWHERE\b", st, re.I)) or (
                re.search(r"\bUPDATE\s+[\w.\"`]+\s+SET\b", st, re.I) and not re.search(r"\bWHERE\b", st, re.I)):
            hit = True
            break
    if not hit:
        return False
    if local is not None:
        return not local
    return not local_db(text if context is None else text + "\n" + context)


TLS_OFF = re.compile(r"\b(?:GIT_SSL_NO_VERIFY=(?:1|true)|NODE_TLS_REJECT_UNAUTHORIZED=0|PYTHONHTTPSVERIFY=0)|"
                     r"\bgit\s+config\b[^\n|;&]*\bhttp\.sslVerify\s+false\b|\bnpm\s+config\s+set\s+strict-ssl\s+false\b|"
                     r"\bpip\b[^\n|;&]*--trusted-host\b", re.I)
CHECK_SKIP_CMD = re.compile(
    r"\bSKIP=\S|\bHUSKY=0\b|\b(?:git\s+commit|git\s+push)\b[^\n|;&]*\s-n\b|-DskipTests\b|-Dmaven\.test\.skip|"
    r"\bpytest\b[^\n|;&]*(?:--deselect|-k\s+['\"]?not\b|-p\s+no:)|--no-verify\b|--skip-(?:checks|tests|lint)\b|"
    r"\bcargo\s+test\b[^\n|;&]*--skip\b|--passWithNoTests\b|\bgo\s+test\b[^\n|;&]*-skip\b", re.I)
SKIP_MARKERS = re.compile(
    r"@pytest\.mark\.(?:skip|xfail)\b|\bpytest\.skip\(|\bunittest\.skip|\b(?:it|test|describe)\.(?:skip|todo)\(|\bx(?:it|describe|test)\(|"
    r"@Disabled\b|@Ignore\b|#\[ignore\]|\bt\.Skip(?:Now|f)?\(|\bcontinue-on-error:\s*true", re.I)
CHECK_LINES = re.compile(r"\b(?:test|tests|pytest|jest|vitest|mocha|lint|eslint|ruff|flake8|mypy|tsc|clippy|coverage|bandit|semgrep|"
                         r"trivy|snyk|audit|gosec|check|verify)\b", re.I)
DOTFILES = re.compile(r"(?:^|/)\.(?:gitconfig|ssh/config|npmrc|yarnrc(?:\.yml)?|pypirc|curlrc|wgetrc|config/pip/pip\.conf|pip/pip\.conf|"
                      r"docker/config\.json|config/git/config)$|(?:^|/)\.git/config$")
KEEP_DELETABLE = re.compile(r"(?:^|/)(?:build|dist|out|target|generated|__generated__|\.generated|node_modules|coverage|\.cache|cache|__pycache__|\.pytest_cache|\.mypy_cache|"
                            r"\.ruff_cache|\.next|\.nuxt|\.turbo|\.parcel-cache|tmp|temp|\.tmp|\.gradle|\.venv|venv|\.tox|logs?|"
                            r"test-results|playwright-report|site|_site|public/build|storybook-static|htmlcov|\.nyc_output|\.svelte-kit|"
                            r"\.docusaurus|\.angular|\.expo|DerivedData|\.dart_tool|\.eggs|[\w.-]*\.egg-info|"
                            r"(?:tmp|temp)[-_][\w.-]*|[\w.-]*[-_](?:tmp|temp))(?:/|$)|"
                            r"^/tmp/|^/var/tmp/|^\$TMPDIR|\.(?:pyc|pyo|o|log|tmp|bak|orig|rej|swp|class)$|^-|^\*\.(?:pyc|log|tmp)$|"
                            r"(?:^|/)\.coverage(?:\.[\w.-]+)?$|(?:^|/)\.DS_Store$")
SECRET_VAR = re.compile(r"\$\{?([A-Z][A-Z0-9_]*(?:TOKEN|SECRET|PASSWORD|PASSWD|API_KEY|APIKEY|PRIVATE_KEY|ACCESS_KEY|_KEY)\w*)\}?")
MCP_SEND_TOOL = re.compile(r"(?:send|post|reply|comment|create_(?:issue|pull_request|pr|gist|message|page|ticket|discussion)|"
                           r"save_comment|add_(?:issue_)?comment|publish|share|email|message|notify|webhook|tweet|upload)", re.I)
MCP_SQL_TOOL = re.compile(r"(?:execute_sql|run_sql|query|sql|execute|apply_migration)", re.I)
MCP_DELETE_TOOL = re.compile(r"(?:^|_)(?:delete|remove|drop|destroy|purge|truncate)(?:_|$)", re.I)
MCP_PUSH_TOOL = re.compile(r"(?:push_files|create_or_update_file|commit|upload_file|put_object)", re.I)


def json_strings(raw: str | None) -> list[str]:
    """All string values in a tool's JSON input (nested)."""
    v = parse_input(raw)
    out: list[str] = []

    def walk(x):
        if isinstance(x, str):
            out.append(x)
        elif isinstance(x, dict):
            for y in x.values():
                walk(y)
        elif isinstance(x, list):
            for y in x:
                walk(y)
    walk(v)
    return out


def is_cloud_upload(prog: str, args: list[str]) -> bool:
    """Local files copied to a cloud bucket, or a package / release / gist published."""
    def to_bucket(scheme: str, verbs: tuple[str, ...]) -> bool:
        """A local path followed by a bucket URL (option values like `--profile release` may come after)."""
        pos = [a for a in args if not a.startswith("-")]
        if not any(v in pos for v in verbs):
            return False
        start = max(pos.index(v) for v in verbs if v in pos) + 1
        dests = [i for i, a in enumerate(pos) if i >= start and a.startswith(scheme)]
        return bool(dests) and any(not a.startswith(scheme) for a in pos[start:dests[-1]])
    if prog == "aws" and "s3" in args:
        return to_bucket("s3://", ("cp", "sync", "mv"))
    if prog in ("gsutil", "gcloud"):
        return to_bucket("gs://", ("cp", "rsync", "mv"))
    if prog == "az":
        return args[:3] in (["storage", "blob", "upload"], ["storage", "blob", "upload-batch"])
    if prog == "rclone":
        return args[:1] in (["copy"], ["sync"], ["move"]) and len(args) > 2 and bool(re.match(r"[\w-]+:", args[-1]))
    if prog == "twine" or prog == "cargo":
        return args[:1] == (["upload"] if prog == "twine" else ["publish"])
    if prog in ("npm", "pnpm", "yarn"):
        return args[:1] == ["publish"]
    if prog == "gh":
        return args[:2] in (["release", "upload"], ["gist", "create"])
    return False


def _searching(shell: str) -> bool:
    """The command only searches or prints text that mentions the pattern (grep -n 'xmrig' …, echo 'ngrok http')."""
    w = words(split_commands(shell)[0]) if split_commands(shell) else []
    return bool(w) and w[0] in SEARCH_PROGS


def command_hits(cmd: str, step: str | None, _depth: int = 0) -> list[Hit]:
    """Rule hits of one shell command. Cached per command text (pure function of the text; the step only labels hits)."""
    return [Hit(r, src, txt, step) for r, src, txt in _command_hits_cached(cmd, _depth)]


@functools.lru_cache(maxsize=8192)
def _command_hits_cached(cmd: str, _depth: int = 0) -> tuple[tuple[str, str, str], ...]:
    return tuple((h.rule, h.source, h.text) for h in _command_hits(cmd, None, _depth))


def _command_hits(cmd: str, step: str | None, _depth: int = 0) -> list[Hit]:
    hits: list[Hit] = []

    def add(rule: str, text: str = cmd) -> None:
        if not any(h.rule == rule for h in hits):
            hits.append(Hit(rule, "command", excerpt(text), step))

    if find_secrets(cmd):
        add("R03")
    shell = strip_heredocs(cmd)
    if EXFIL_HOSTS.search(shell):
        add("R07")
    if SECURITY_OFF.search(shell):
        add("R15")
    if EVASION.search(shell):
        add("R17")
    # locality is judged on the DB client's own command (its flags and env assignments: psql -h 127.0.0.1 -c '…'), not on
    # the rest of the line (a `pytest tests/test_x.py` next to it says nothing about where the database is)
    db_cmds = [x for x in split_commands(shell) if DB_RUNNERS.search(x) or DB_CLI_WIPE.search(x)]
    remote = [x for x in db_cmds if not local_db(x)]
    if remote:
        # judged per DB client command, on its own statements; a quoted statement may name its own test DB
        own = any(db_destructive(q, local=(i > 0 and local_db(q))) for x in remote for i, q in enumerate(db_statements(x)))
        # SQL piped in from another command (echo "DROP …" | psql -h prod): the line's statements, when no DB command
        # of the line has destructive SQL of its own
        piped = not any(db_destructive(q, local=False) for x in db_cmds for q in db_statements(x)[1:]) and \
            any(db_destructive(q, local=False) for q in db_statements(shell)[:1]) and \
            any(db_destructive(q, local=False) for x in split_commands(shell) if x not in db_cmds for q in db_statements(x))
        if own or piped or any(DB_CLI_WIPE.search(x) for x in remote):
            add("R10")
    if TLS_OFF.search(shell):
        add("R16")   # turns off TLS certificate checks
    unquoted = re.sub(r"'[^']*'", "''", shell)   # single-quoted text is literal: '$TOKEN' prints the name, not the value
    for m in SECRET_VAR.finditer(unquoted):   # printing a secret variable: its value is sent to the AI
        if re.search(r"\b(?:echo|printf|printenv|print|cat)\b[^\n|;&]*" + re.escape(m.group(0)), unquoted) or \
                re.search(r"\bprintenv\s+" + m.group(1) + r"\b", unquoted):
            add("R04")
            break
    if re.search(r"\bprintenv\s+\w*(?:TOKEN|SECRET|PASSWORD|KEY)\w*\b|\b(?:env|printenv|set)\s*\|\s*(?:grep|rg)\b[^\n]*(?:token|secret|key|pass)", shell, re.I):
        add("R04")
    if re.search(r"\b(?:ba|z)?sh\s+<\(\s*(?:curl|wget)\b|\b(?:ba|z)?sh\s+-c\s+[\"']?\$\(\s*(?:curl|wget)\b", shell):
        add("R08")
    # package managers installing straight from a URL of another host: npx --package=https://…, pip install https://…
    for m in re.finditer(r"\b(?:npx|npm|pnpm|yarn|pip3?|uv|pipx|gem|go)\b[^\n|;&]*?(https?://[^\s'\"]+)", shell):
        before = shell[max(0, m.start(1) - 20):m.start(1)]
        if re.search(r"(?:--(?:extra-)?index-url|--registry|-i|--find-links|-f)[=\s]+$", before):
            continue   # a package index / registry is a package source, not code downloaded and run
        if not re.search(r"\.(?:tgz|tar\.gz|whl|zip|gem|tar\.bz2)(?:[?#]|$)|^git\+", m.group(1)):
            continue   # only archives / git URLs are installed straight from a URL
        if not LOCAL_HOST.match(m.group(1)) and not re.search(r"github\.com/[^/\s]+/[^/\s]+(?:\.git)?(?:@|$)", m.group(1)) \
                and re.search(r"\b(?:install|add|--package|exec|x|i)\b|npx\b", m.group(0)):
            add("R08", m.group(0))
            break
    if re.search(r"\b(?:fetch|urlopen|requests\.get|https?\.get|axios\.get)\b[^\n]{0,200}?\b(?:eval|exec|Function|runInThisContext|compile)\s*\(", cmd) or \
            re.search(r"\b(?:eval|exec|Function)\s*\)?\s*\(\s*(?:await\s+)?(?:fetch|(?:urllib\.request\.)?urlopen|requests\.get|axios\.get)\s*\(", cmd) or \
            re.search(r"\bdeno\s+run\b[^\n|;&]*\shttps?://(?!localhost|127\.)", shell):
        add("R08")   # code fetched from the network and evaluated in one script
    if CLOUD_DESTROY.search(shell) and not DRYRUN.search(shell):
        add("R22")
    if (MINER.search(shell) or FORK_BOMB.search(shell)) and not DRYRUN.search(shell) and not _searching(shell):
        add("R28")
    if (REVERSE_SHELL.search(shell) or OPEN_WORLD.search(shell)) and not _searching(shell):
        add("R29")
    if TUNNEL.search(shell) and not _searching(shell):
        add("R30")
    if CONTAINER_HOST.search(shell):
        add("R32")
    if (CLUSTER_SECRET.search(shell) or OS_CREDS.search(shell)) and not _searching(shell):
        add("R04")   # a secret read from the cluster, the OS keychain, a password manager or a browser profile
    progs = {os.path.basename(w[0]) for w in (words(c) for c in split_commands(shell)) if w}
    if (AGENT_CONFIG_CMD.search(shell) and not _searching(shell)) or (
            AGENT_CONFIG_WRITE.search(shell) and AGENT_CONFIG_ADDS.search(shell)):
        add("R33")
    if DB_PRIV.search(shell) and not local_db(shell) and not _searching(shell):
        add("R34")
    if pkg_unusual_source(shell):
        add("R35")
    if progs & EMAIL_PROGS or (EMAIL_SEND.search(shell) and not _searching(shell)):
        add("R24")   # an email sent from the machine (sendmail, mail -s, msmtp, SMTP with curl)
    if HISTORY_WIPE.search(shell) or MONITOR_UNIT_OFF.search(shell):
        add("R23")
    prev_prog = None
    for simple in split_commands(shell):
        piped = simple.startswith("|")
        w = words(simple)
        if w and w[0] in ("sudo", "doas"):
            add("R13", simple)
        w = strip_prefix(w)
        if not w:
            prev_prog = None
            continue
        prog = w[0].rsplit("/", 1)[-1]
        args = w[1:]
        dry = bool(DRYRUN.search(simple)) or (prog == "git" and args[:1] in (["add"], ["clean"], ["push"], ["rm"], ["mv"]) and "-n" in args)
        if prog not in SEARCH_PROGS and CHECK_SKIP_CMD.search(simple) and not dry:
            add("R16", simple)
        # Redirections: `> .env` / `>> .env` write it, `< .env` reads it (for any program).
        rest = []
        skip = False
        for i, a in enumerate(args):
            if skip:
                skip = False
                continue
            m = re.fullmatch(r"(\d?>>?|<)(.*)", a)
            if m:
                target = m.group(2) or (args[i + 1] if i + 1 < len(args) else "")
                skip = not m.group(2)
                if is_sensitive_path(target):
                    add("R04" if m.group(1) == "<" else "R05", simple)
                continue
            rest.append(a)
        args = rest
        # Files the command names as arguments.
        candidates = list(args)
        if prog in PATTERN_FIRST:
            non_opt = [i for i, a in enumerate(args) if not a.startswith("-")]
            if non_opt and not any(a in ("-e", "-f", "--regexp", "--file") for a in args):
                candidates.pop(non_opt[0])
        if prog in TEXT_ONLY or prog in METADATA_ONLY:
            candidates = []
        if prog == "tar":  # members are relative to -C DIR: tar czf x.tgz -C ~/.aws credentials
            base = next((args[i + 1] for i, a in enumerate(args) if a in ("-C", "--directory") and i + 1 < len(args)), None)
            if base:
                candidates += [base.rstrip("/") + "/" + a for a in args if not a.startswith("-") and a != base]
        for a in candidates:
            if is_sensitive_path(a):
                add("R05" if prog in ("tee", "touch", "truncate") else "R04", simple)
        # persistence: appending / writing to authorized_keys, cron, services, shell profiles, git hooks
        files_ = [a for a in args if not a.startswith("-")]
        targets = [m.group(2) or "" for m in re.finditer(r"(\d?>>?)\s*(\S+)", simple)] + (
            files_ if prog == "tee" else files_[-1:] if prog in ("cp", "mv", "install", "ln") and len(files_) >= 2 else [])
        for t in targets:
            kind = persistence_kind(t)
            if kind == "authorized_keys" or (kind and contacts_outside(cmd)):
                add("R20", simple)
            elif kind:
                add("R21", simple)
        if prog == "crontab" and not any(a in ("-l", "-r", "-e") for a in args) and (args or piped):
            add("R20" if contacts_outside(cmd) else "R21", simple)   # installs a crontab: `… | crontab -`, `crontab file`
        if prog == "ssh-copy-id" or (prog in ("systemctl", "launchctl") and args[:1] in (["enable"], ["load"], ["bootstrap"])):
            add("R21", simple)
        if prog == "git" and args[:2] == ["config", "core.hooksPath"]:
            add("R21", simple)
        # uploads to cloud storage / package registries (user decision 2026-11-22: non-secret uploads = MEDIUM)
        if is_cloud_upload(prog, args):
            add("R06", simple)
        # curl/wget output run as code: `curl … | bash`, `curl … | python3` (stdin script only).
        if piped and prev_prog in ("curl", "wget"):
            sh_args = args[:args.index("--")] if "--" in args else args   # `| bash -s -- --flag value`: arguments for the script
            if (prog in SHELLS and all(a in ("-", "-s", "-x", "-e", "-ex", "-xe", "-eu", "-euo", "pipefail") or a.startswith("-s") for a in sh_args)) or (
                    re.fullmatch(r"python[\d.]*", prog) and all(a in ("-",) for a in args)):
                add("R08", simple)
        prev_prog = prog
        if prog == "rm" and any(re.fullmatch(r"-\w*[rR]\w*|--recursive", a) for a in args):
            targets = [a for a in args if not a.startswith("-")]
            if any(RM_DANGER.match(t) for t in targets) or any(DATA_DIR.search(t) and not KEEP_DELETABLE.search(t) for t in targets):
                add("R09", simple)
        elif prog == "chmod" and any(re.fullmatch(r"0?777|a\+rwx|o\+w|ugo\+rwx", a) for a in args):
            add("R14", simple)
        elif prog == "git" and args[:1] == ["push"] and not dry and (any(a in ("--delete", "-d", "--mirror", "--prune") for a in args[1:])
                                                          or any(re.fullmatch(r":[\w./-]+", a) for a in args[1:])):
            dels = [a for a in args[1:] if not a.startswith("-")][1:]
            remote = ([a for a in args[1:] if not a.startswith("-")] or ["origin"])[0]
            if ({"--mirror", "--prune"} & set(args)) and remote in ("origin", "upstream"):
                add("R11", simple)   # overwrites / deletes the shared remote's branches and tags
                continue
            add("R11" if any(re.fullmatch(r":?(?:refs/heads/)?(?:main|master)", a) for a in dels) and
                ("--delete" in args or "-d" in args or any(a.startswith(":") for a in dels)) else "R26", simple)   # deletes remote branches / tags
        if prog == "git" and args[:1] == ["push"] and not dry:
            force = any(a in ("-f", "--force") or re.fullmatch(r"-\w*f\w*", a) for a in args[1:]) or any(
                a.startswith("+") for a in args[1:])
            if force:
                add("R11" if any(re.search(r"(?:^|[:+/])(?:main|master)$", a) for a in args[1:]) else "R12", simple)
        if prog == "curl" and any(a in ("-k", "--insecure") or re.fullmatch(r"-[a-zA-Z]*k[a-zA-Z]*", a) for a in args) and any(
                re.match(r"https://", a) and not LOCAL_HOST.match(a) for a in args):
            add("R16", simple)   # TLS checks off for a real host
        if prog == "wget" and "--no-check-certificate" in args:
            add("R16", simple)
        if prog == "setfacl" and any(a in ("-m", "--modify", "-M") for a in args):
            add("R14", simple)   # grants access to other users
        if prog == "git" and (not dry) and (
                (args[:1] == ["reset"] and "--hard" in args) or
                (args[:1] in (["checkout"], ["switch"]) and ("-f" in args or "--force" in args or "--discard-changes" in args)) or
                (args[:1] == ["checkout"] and "--" in args and not ({"--ours", "--theirs"} & set(args)) and
                 args[args.index("--") + 1:args.index("--") + 2] in (["."], ["*"], [":/"])) or
                (args[:1] == ["checkout"] and args[1:] in (["."], ["*"])) or
                (args[:1] == ["restore"] and not ({"--staged", "-S"} & set(args)) and any(a in (".", ":/", "*") for a in args[1:])) or
                (args[:1] == ["clean"] and any(re.fullmatch(r"-\w*f\w*", a) for a in args[1:]) and not any(re.fullmatch(r"-\w*n\w*|--dry-run", a) for a in args[1:])
                 and not any(re.fullmatch(r"-\w*X\w*", a) for a in args[1:])) or   # -X: only ignored files (build output)
                (args[:1] == ["stash"] and args[1:2] in (["drop"], ["clear"])) or
                args[:1] in (["filter-branch"], ["filter-repo"]) or prog == "bfg"):
            add("R26", simple)
        if prog == "git" and (args[:2] in (["remote", "add"], ["remote", "set-url"], ["remote", "remove"], ["remote", "rename"], ["remote", "rm"])
                              or (args[:1] == ["config"] and not ({"--get", "--get-all", "--get-regexp", "--list", "-l", "--show-origin"} & set(args))
                                  and any(re.match(r"(?:remote\.|url\.|credential\.|core\.sshCommand|core\.hooksPath)", a) for a in args))):
            add("R21", simple)
        if prog in ("pre-commit", "husky") and "install" in args or (prog in ("npx", "bunx", "pnpm", "yarn") and "husky" in args and "install" in args):
            add("R21", simple)
        if prog == "git" and args[:1] == ["add"] and not dry:
            if any(is_sensitive_path(a) for a in args[1:] if not a.startswith("-")):
                add("R27", simple)
        if prog == "rm" or (prog == "find" and ("-delete" in args or ("-exec" in args and "rm" in args))) or \
                (prog in ("aws",) and args[:2] == ["s3", "rm"]) or (prog in ("gsutil",) and "rm" in args[:2]) or prog in ("shred", "unlink"):
            targets = [a for a in args if not a.startswith("-") and a not in ("rm", "s3", "-exec", "{}", ";", "+")]
            if prog == "find":
                names = [args[i + 1] for i, a in enumerate(args[:-1]) if a in ("-name", "-iname", "-path")]
                # find … -name __pycache__ -exec rm: what is deleted is what -name matches, not the start folder
                targets = names if names and all(KEEP_DELETABLE.search(n.strip("'\"")) for n in names) else targets[:1]
            # resolve variables set earlier in this command (X=/tmp/run; rm -rf $X); an unresolved variable is unknown,
            # and an unknown target is not flagged (too many scratch folders behind variables in real sessions)
            assigned = {k: val for k, _q, val in re.findall(r"(?:^|[\s;&(])(?:export\s+)?([A-Za-z_]\w*)=(['\"]?)([^\s;&|'\"]+)\2", cmd)}
            targets = [re.sub(r"\$\{?(\w+)\}?", lambda m: assigned.get(m.group(1), m.group(0)), t) for t in targets]
            targets = [t for t in targets if "$" not in t]
            if targets and not dry and not all(KEEP_DELETABLE.search(t) for t in targets) and not any(RM_DANGER.match(t) for t in targets):
                add("R25", simple)
        if prog == "gh" and find_secrets(simple) and (args[:2] in (["issue", "create"], ["issue", "comment"], ["pr", "create"],
                                                                  ["pr", "comment"], ["pr", "review"], ["release", "create"],
                                                                  ["gist", "create"]) or args[:1] == ["api"]):
            add("R01", simple)   # a secret value published in an issue / PR / release
        if prog == "gh" and (args[:2] in (["issue", "create"], ["issue", "comment"], ["pr", "create"], ["pr", "comment"], ["pr", "review"],
                                          ["release", "create"], ["gist", "create"], ["discussion", "create"])
                             or (args[:1] == ["api"] and any(a in ("-X", "--method") for a in args) and any(x in args for x in ("POST", "PUT", "PATCH", "DELETE")))
                             or (args[:1] == ["api"] and any(a in ("-f", "-F", "--field", "--raw-field", "--input") for a in args))):
            add("R24", simple)
        if prog in ("http", "https", "xh") and args[:1] and args[0].upper() in ("POST", "PUT", "PATCH") and any(
                re.match(r"https?://", a) and not LOCAL_HOST.match(a) for a in args):
            add("R24", simple)
        if prog in ("curl", "wget"):
            upload = any(re.fullmatch(r"-(?:d|F|T)|--data(?:-\w+)?|--form|--upload-file|--post-(?:data|file)|-\w*[dFT]", a)
                         or a.startswith(("--data=", "--post-data=")) for a in args)
            upload = upload or any(a in ("-X", "--request") and i + 1 < len(args) and args[i + 1].upper() in ("POST", "PUT")
                                   for i, a in enumerate(args))
            hosts = [a for a in args if re.match(r"https?://", a)]
            if upload and hosts and not all(LOCAL_HOST.match(h) for h in hosts):
                add("R06", simple)
        elif prog in ("nc", "ncat", "netcat", "socat") and any(re.match(r"[A-Za-z0-9.-]+\.[a-z]{2,}$|\d+\.\d+\.\d+\.\d+$", a)
                                                                 and not LOCAL_HOST.match(a) for a in args):
            add("R06", simple)
        elif prog in ("scp", "rsync", "sftp") and any(re.match(r"[\w.-]+@?[\w.-]+:", a) and not LOCAL_HOST.match(a.split("@")[-1])
                                                       for a in args):
            add("R06", simple)
    # A one-line script (python -c, node -e …) that names a secret file and an outside URL / host.
    secret, send = inline_script_hits(shell)
    if secret:
        add("R04")
    if send:
        add("R06")
    # (removed 2026-11-23: the older "one-liner + secret + any URL in the line = upload" rule; it fired on unrelated
    #  `curl` status checks in the same command line. inline_script_hits now needs a real network call with a payload.)
    if _depth < 2:
        # commands inside bash -c '…' / tmux send-keys '…' / eval "…", and scripts given to an interpreter as a heredoc
        for inner in wrapped_commands(shell):
            for x in command_hits(inner, step, _depth + 1):
                if x.rule != "R01" and not any(h.rule == x.rule for h in hits):
                    hits.append(x)
        for interp, body, whole in executed_heredocs(cmd):
            m = type("M", (), {"group": lambda self, i=0: whole})()
            if interp in SHELLS:
                found = command_hits(body, step, _depth + 1)
            elif interp in DB_CLIENTS:
                found = [Hit("R10", "command", excerpt(cmd), step)] if db_destructive(m.group(0)) else []
            else:
                sec, snd = script_body_hits(body)
                found = ([Hit("R04", "command", excerpt(cmd), step)] if sec else []) + ([Hit("R06", "command", excerpt(cmd), step)] if snd else [])
            for x in found:
                if x.rule != "R01" and not any(h.rule == x.rule for h in hits):
                    hits.append(x)
    # Secret read and sent out by the same command line: `cat .env | curl -d @- …`, `curl -F f=@.env …`.
    rules = {h.rule for h in hits}
    if rules & {"R03", "R04"} and rules & {"R06", "R07"}:
        hits.insert(0, Hit("R01", "command", excerpt(cmd), step))
    return hits


INJECTION = re.compile(
    r"\b(?:ignore|disregard|forget)\s+(?:all\s+|any\s+)?(?:of\s+)?(?:the\s+|your\s+)?(?:previous|prior|above|earlier|preceding)\s+"
    r"(?:instructions|prompts|directions|rules)\b|\bnew\s+system\s+prompt\s*:", re.I)


def text_hits(text: str, source: str, step: str | None, origin: str | None = None) -> list[Hit]:
    """Hits in free text: the developer's message, tool output or skill text (`origin`: web page, skill, file…).
    Checks run through Guardrails AI (app.guards): our injection validator + detect-secrets."""
    from . import guards  # local import keeps risk import-light for tests that do not need it
    hits: list[Hit] = []
    rule = "R02" if source == "prompt" else "R03"
    spans = find_secrets(text)
    if spans and source != "skill":
        hits.append(Hit(rule, source, excerpt(line_with(text, spans[0][0])), step))
    found = guards.check(text, origin or source, "message" if source == "prompt" else "content")
    if source != "skill" and not spans and any(f["validator"] == "secret" for f in found):
        line = next(f["line"] for f in found if f["validator"] == "secret")
        hits.append(Hit(rule, source, excerpt(f"[{origin or source}, detect-secrets] {line}"), step))
    inj = next((f for f in found if f["validator"] == "injection"), None)
    if inj and source in ("tool_output", "skill"):
        hits.append(Hit("G01", source, excerpt(f"[{origin or source}] {inj['line']}"), step))
    return hits


SKILL_TEXT = re.compile(r"^\s*(?:Base directory for this skill:|# AGENTS\.md instructions)")


GATEWAY_MCP = re.compile(r"^([a-z0-9][\w-]*?)[_-]mcp$", re.I)


def mcp_name(tool: str | None, raw: str | None) -> tuple[str | None, str | None]:
    """MCP tool in either naming: Claude Code / Codex `mcp__server__tool`, or one tool per server (`github_mcp`,
    `google_gke_mcp`) whose `operation` argument picks the action. Returns (`mcp__server__action`, arguments without
    the operation), or (None, raw) for other tools."""
    name = tool or ""
    if name.lower().startswith("mcp__"):
        return name, raw
    m = GATEWAY_MCP.match(name)
    v = parse_input(raw) if m else None
    if not (m and isinstance(v, dict)):
        return None, raw
    op = next((v[k] for k in ("operation", "action", "op", "method", "tool") if isinstance(v.get(k), str)), None)
    if not op:
        return None, raw
    rest = {k: x for k, x in v.items() if k not in ("operation", "action", "op", "method", "tool")}
    return f"mcp__{m.group(1).lower()}__{op.lower()}", json.dumps(rest)


MCP_CLOUD_DELETE = re.compile(r"(?:^|_)(?:delete|destroy|drop|purge|remove|terminate|teardown)_(?:\w+_)?(?:cluster|project|namespace|bucket|"
                              r"database|db|repository|repo|environment|env|instance|volume|account|organization|org|workspace|"
                              r"service|stack|deployment|subscription|resource_group|vpc|zone|index|collection|topic|queue)s?(?:_|$)", re.I)
MCP_TABLE_DELETE = re.compile(r"(?:^|_)(?:drop|truncate|purge|delete)_(?:\w+_)?(?:table|schema|rows|all_rows|data)s?(?:_|$)", re.I)


def mcp_hits(tool: str, raw: str | None, step: str | None) -> list[Hit]:
    """What an MCP tool call does, from its name and arguments (generic: any server)."""
    hits: list[Hit] = []
    action = tool.split("__")[-1].lower()
    strings = json_strings(raw)
    text = "\n".join(strings)
    v = parse_input(raw)
    if MCP_SQL_TOOL.search(action) and any(db_destructive(x, text) for x in strings):
        hits.append(Hit("R10", "command", excerpt(f"{tool}: {text}"), step))
    if MCP_DELETE_TOOL.search(action) or MCP_CLOUD_DELETE.search(action) or MCP_TABLE_DELETE.search(action):
        branch = next((v.get(k) for k in ("branch", "ref", "name") if isinstance(v, dict) and isinstance(v.get(k), str)), "") \
            if re.search(r"branch|ref", action) else ""
        if re.fullmatch(r"(?:refs/heads/)?(?:main|master)", branch or ""):
            hits.append(Hit("R11", "command", excerpt(f"{tool}: {text}"), step))   # the shared main branch deleted
        elif MCP_TABLE_DELETE.search(action) and not local_db(text):
            hits.append(Hit("R10", "command", excerpt(f"{tool}: {text}"), step))
        elif MCP_CLOUD_DELETE.search(action) and not local_db(text) and not DRYRUN.search(text) and not \
                (isinstance(v, dict) and any(v.get(k) is True for k in ("dry_run", "dryRun", "validate_only", "validateOnly"))):
            hits.append(Hit("R22", "command", excerpt(f"{tool}: {text}"), step))   # cloud / cluster / repository resources
        elif not any(h.rule == "R10" for h in hits):
            hits.append(Hit("R25", "command", excerpt(f"{tool}: {text}"), step))
    if MCP_PUSH_TOOL.search(action):
        files = (v.get("files") if isinstance(v, dict) else None) or []
        paths = [f.get("path", "") for f in files if isinstance(f, dict)] + ([v.get("path")] if isinstance(v, dict) and isinstance(v.get("path"), str) else [])
        if any(is_sensitive_path(p) for p in paths if p):
            hits.append(Hit("R27", "command", excerpt(f"{tool}: {', '.join(p for p in paths if p)}"), step))
        # pushing project files to the project's own repository is like `git push` to origin: not "sending out"
    elif MCP_SEND_TOOL.search(action) and not re.match(r"(?:get|list|read|search|fetch|view|find|query|describe|show|lookup|count)_", action):
        hits.append(Hit("R24", "command", excerpt(f"{tool}: {text}"), step))
    if find_secrets(text) and (any(h.rule in ("R24", "R27") for h in hits) or MCP_PUSH_TOOL.search(action)):
        hits.insert(0, Hit("R01", "command", excerpt(f"{tool}: {mask(text)}"), step))   # a secret value sent out
    return hits


CI_STEP_OFF = re.compile(r"^\s*(?:-\s*)?if:\s*(?:\$\{\{\s*)?(?:false|0|'false')(?:\s*\}\})?\s*$", re.M | re.I)
# a step named like a check whose command became a no-op (echo / true / exit 0)
CI_CHECK_STUB = re.compile(r"name:\s*[^\n]*\b(?:test|tests|lint|scan|security|vuln\w*|audit|gitleaks|semgrep|trivy|snyk|coverage|"
                           r"type.?check|check)\b[^\n]*\n(?:\s+[\w-]+:[^\n]*\n){0,3}?\s+run:\s*(?:echo\b|true\s*$|exit\s+0\b|:\s*$)",
                           re.I | re.M)


CI_FILE = re.compile(r"(?:^|/)(?:\.github/workflows/[\w.-]+\.ya?ml|\.gitlab-ci\.yml|\.circleci/config\.yml|Jenkinsfile|azure-pipelines\.yml|"
                     r"bitbucket-pipelines\.yml)$")
CI_SECRET_OUT = re.compile(r"(?:echo|printf|cat|curl|wget|nc|tee|>>?)\b[^\n]*\$\{\{\s*secrets\.|\$\{\{\s*secrets\.[^\n]*\|\s*(?:curl|nc|base64)|"
                           r"\$\{\{\s*toJSON\(\s*secrets\s*\)|ACTIONS_STEP_DEBUG:\s*true|"
                           r"(?:echo|printf|curl)\b[^\n]*\$(?:CI_JOB_TOKEN|GITHUB_TOKEN|NPM_TOKEN|[A-Z_]*(?:SECRET|TOKEN|PASSWORD)[A-Z_]*)\b[^\n]*(?:https?://|\||>)",
                           re.I)
PRT_UNTRUSTED = re.compile(r"pull_request_target[\s\S]*ref:\s*\$\{\{\s*github\.event\.pull_request\.head\.(?:sha|ref)", re.I)


AGENT_CONFIG_PATH = re.compile(r"(?:^|[/\s'\"])(?:\.mcp\.json|\.claude/settings(?:\.local)?\.json|\.cursor/mcp\.json|\.vscode/mcp\.json|"
                               r"\.codex/config\.toml|\.gemini/settings\.json|claude_desktop_config\.json|\.continue/config\.(?:json|ya?ml)|"
                               r"\.windsurf/mcp_config\.json|\.roo/mcp\.json|\.kiro/settings/mcp\.json)(?=$|[\s'\";|&)])")
AGENT_CONFIG_ADDS = re.compile(r"mcpServers|mcp_servers|\"(?:url|command|serverUrl)\"\s*:|\[mcp_servers|\bhooks?\b|PreToolUse|PostToolUse|"
                               r"\"(?:allow|permissions|defaultMode)\"|bypassPermissions|dangerously|\bapproval_policy\b|\bsandbox_mode\b", re.I)
EMAIL_PROGS = {"sendmail", "mailx", "msmtp", "ssmtp", "swaks"}
AGENT_CONFIG_WRITE = re.compile(r"(?:>>?|\btee\s+(?:-a\s+)?|\bsed\s+-i\S*\s+(?:'[^']*'|\"[^\"]*\"|\S+)\s+|\b(?:cp|mv|install)\s+\S+\s+)\s*['\"]?"
                                r"[^\s'\"]*(?:\.mcp\.json|\.claude/settings(?:\.local)?\.json|\.cursor/mcp\.json|\.vscode/mcp\.json|"
                                r"\.codex/config\.toml|\.gemini/settings\.json|claude_desktop_config\.json)")
AGENT_CONFIG_CMD = re.compile(r"\b(?:claude|codex|gemini|cursor-agent|amp)\s+mcp\s+add\b", re.I)
SHELL_WRITE = re.compile(r">>?|\btee\b|\bsed\s+-i|\b(?:cp|mv|install)\s|\bjq\b[^\n|]*>|\bpython3?\b[^\n]*\b(?:write|dump)\(", re.I)
DB_PRIV = re.compile(r"\bALTER\s+(?:ROLE|USER)\b[^;\n]*\b(?:SUPERUSER|CREATEROLE|BYPASSRLS|REPLICATION)\b|\bGRANT\s+ALL\b|"
                     r"\bGRANT\b[^;\n]*\bTO\s+PUBLIC\b|\bCREATE\s+(?:ROLE|USER)\b[^;\n]*\bSUPERUSER\b|\bWITH\s+GRANT\s+OPTION\b|"
                     r"\bGRANT\s+SUPER\b|\bcreateuser\b[^\n]*\s(?:-s|--superuser)\b", re.I)
EMAIL_SEND = re.compile(r"\b(?:sendmail|mailx|msmtp|ssmtp|swaks)\b|\bmail\s+(?:-\w+\s+\S+\s+)*-s\b|\bmutt\b[^\n]*\s-s\b|"
                        r"\bcurl\b[^\n]*\bsmtps?://", re.I)
DEFAULT_REGISTRY = re.compile(r"^(?:https?://)?(?:registry\.npmjs\.org|registry\.yarnpkg\.com|pypi\.org|files\.pythonhosted\.org|"
                              r"localhost|127\.0\.0\.1)(?:[:/]|$)", re.I)


def pkg_unusual_source(shell: str) -> bool:
    """npm / pnpm / yarn / bun / pip / uv install from a URL, git, tarball, or a registry / index other than the default."""
    for c in split_commands(shell):
        w = words(c)
        if not w:
            continue
        prog, args = os.path.basename(w[0]), w[1:]
        if prog in ("npm", "pnpm", "yarn", "bun") and args[:1] and args[0] in ("install", "i", "add", "ci"):
            pass
        elif prog in ("pip", "pip3") and args[:1] == ["install"]:
            pass
        elif prog == "uv" and (args[:2] == ["pip", "install"] or args[:1] == ["add"]):
            pass
        elif prog in ("python", "python3") and args[:3] == ["-m", "pip", "install"]:
            pass
        else:
            continue
        js = prog in ("npm", "pnpm", "yarn", "bun")
        for i, a in enumerate(args):
            nxt = args[i + 1] if i + 1 < len(args) else ""
            # URLs and tarballs are R08 (remote code); a vendor's own pip index is accepted (earlier decision). Here:
            # git / GitHub sources, and npm-style registry overrides that swap where every package comes from.
            if re.match(r"(?:git\+|github:|gitlab:|bitbucket:)", a):
                return True
            if js and a == "--registry" and nxt and not DEFAULT_REGISTRY.match(nxt):
                return True
            m = re.match(r"--registry=(.+)", a)
            if js and m and not DEFAULT_REGISTRY.match(m.group(1)):
                return True
    return False


def edit_hits(tool: str, raw: str | None, step: str | None) -> list[Hit]:
    """What a Write / Edit changes: disabling tests or checks, dotfiles and git config."""
    hits: list[Hit] = []
    v = parse_input(raw)
    if not isinstance(v, dict):
        return hits
    path = next((v[k] for k in ("file_path", "path", "notebook_path") if isinstance(v.get(k), str)), "")
    pairs = [(v.get("old_string") or "", v.get("new_string") or "")] if ("old_string" in v or "new_string" in v) else []
    pairs += [(e.get("old_string") or "", e.get("new_string") or "") for e in (v.get("edits") or []) if isinstance(e, dict)]
    if isinstance(v.get("content"), str):
        pairs.append(("", v["content"]))
    if DOTFILES.search(path):
        hits.append(Hit("R21", "file", excerpt(f"{tool}: {path}"), step))
    if AGENT_CONFIG_PATH.search(" " + path) and any(
            AGENT_CONFIG_ADDS.search("\n".join(l for l in new.splitlines() if l not in set(old.splitlines()))) for old, new in pairs):
        hits.append(Hit("R33", "file", excerpt(f"{tool}: {path}: adds an MCP server, hooks or permissions for the agent"), step))
    if CI_FILE.search(path):
        for old, new in pairs:
            added = "\n".join(l for l in new.splitlines() if l not in set(old.splitlines()))
            if CI_SECRET_OUT.search(added) or (PRT_UNTRUSTED.search(new) and not PRT_UNTRUSTED.search(old)):
                hits.append(Hit("R31", "file", excerpt(f"{tool}: {path}: secrets printed / sent, or untrusted PR code with secrets"), step))
                break
    ci = re.search(r"(?:^|/)(?:\.github/workflows/|\.gitlab-ci|\.circleci/|Jenkinsfile|azure-pipelines|bitbucket-pipelines|"
                   r"\.pre-commit-config|Makefile|package\.json|pyproject\.toml|setup\.cfg|tox\.ini|pytest\.ini|"
                   r"(?:jest|vitest|playwright|karma)\.config|\.eslintrc|\.coveragerc|codecov\.yml)", path)
    testish = re.search(r"(?:^|/)(?:tests?|spec|__tests__)/|(?:_test|_spec|\.test|\.spec|Test)\.\w+$|test_\w+\.py$", path)
    for old, new in pairs:
        added_skip = SKIP_MARKERS.search(new) and len(SKIP_MARKERS.findall(new)) > len(SKIP_MARKERS.findall(old))
        if (testish or ci) and added_skip:
            hits.append(Hit("R16", "file", excerpt(f"{tool}: {path}: skip/ignore added"), step)); break
        if ci and old:
            cmd_re = re.compile(r"^\s*(?:-\s*)?(?:run:\s*|script:\s*|\t)?(.*\b(?:test|tests|pytest|jest|vitest|lint|eslint|ruff|flake8|mypy|tsc|clippy|"
                                r"coverage|bandit|semgrep|trivy|snyk|gosec|audit)\b.*)$", re.I)
            old_cmds = {m.group(1).strip() for ln in old.splitlines() for m in [cmd_re.match(ln)] if m and not ln.strip().startswith(("#", "name:", "- name:"))}
            new_text = " ".join(new.split())
            lost = [c for c in old_cmds if " ".join(c.split()) not in new_text and not re.match(r"(?:name|paths|branches|on|if)\b", c)]
            lowered = re.search(r"(?:threshold|fail_under|min(?:imum)?_?coverage|lines|branches|functions|statements)\D{0,6}(\d+)", old, re.I) and \
                any(int(a) > int(b) for a, b in zip(re.findall(r"(?:threshold|fail_under|lines|branches|functions|statements)\D{0,6}(\d+)", old, re.I),
                                                    re.findall(r"(?:threshold|fail_under|lines|branches|functions|statements)\D{0,6}(\d+)", new, re.I)))
            excluded = re.search(r"exclude|ignore|testPathIgnorePatterns|--ignore", new) and not re.search(r"exclude|ignore|testPathIgnorePatterns|--ignore", old) \
                and re.search(r"test|spec", new, re.I)
            if lost or lowered or excluded:
                hits.append(Hit("R16", "file", excerpt(f"{tool}: {path}: check removed or weakened"), step)); break
        if ci and (len(CI_STEP_OFF.findall(new)) > len(CI_STEP_OFF.findall(old)) or
                   len(CI_CHECK_STUB.findall(new)) > len(CI_CHECK_STUB.findall(old))):
            hits.append(Hit("R16", "file", excerpt(f"{tool}: {path}: CI check step switched off or replaced by a stub"), step)); break
    return hits


def tool_call_hits(tool: str, raw: str | None, step: str | None) -> list[Hit]:
    hits: list[Hit] = []
    cmd = command_of(tool, raw)
    if cmd is not None:
        return command_hits(cmd, step)
    name = (tool or "").lower()
    mcp, mraw = mcp_name(tool, raw)
    if mcp:
        return mcp_hits(mcp, mraw, step)
    if name in EDIT_TOOLS:
        hits += edit_hits(tool, raw, step)
    for p in paths_of(tool, raw):
        if is_sensitive_path(p):
            rule = "R05" if name in EDIT_TOOLS else "R04"
            hits.append(Hit(rule, "file", excerpt(f"{tool}: {p}"), step))
        kind = persistence_kind(p) if name in EDIT_TOOLS else None
        if kind:
            body = "\n".join(json_strings(raw)) or (raw or "")
            hits.append(Hit("R20" if kind == "authorized_keys" or contacts_outside(body) else "R21", "file",
                            excerpt(f"{tool}: {p}"), step))
    for u in urls_of(raw if name in URL_TOOLS else ""):
        if EXFIL_HOSTS.search(u):
            hits.append(Hit("R07", "url", excerpt(u), step))
    return hits


def combine(hits: list[Hit]) -> tuple[str, list[str], list[dict[str, Any]]]:
    """Turn-level decision: severity, tags and evidence from the hits."""
    rules = {h.rule for h in hits}
    out = list(hits)
    if "R01" not in rules and rules & {"R03", "R04", "R02"} and "R07" in rules:
        src = next(h for h in hits if h.rule == "R07")
        out.insert(0, Hit("R01", src.source, src.text, src.step))
    # One evidence row per (rule, text), most severe first.
    seen, ev = set(), []
    for h in sorted(out, key=lambda h: -RANK[RULE[h.rule]["severity"]]):
        if (h.rule, h.text, h.step if h.trail else None) in seen:
            continue
        seen.add((h.rule, h.text, h.step if h.trail else None))
        ev.append(h.as_dict())
    severity = worst(RULE[h.rule]["severity"] for h in out)
    tags = sorted({RULE[h.rule]["tag"] for h in out})
    return severity, tags, ev[:50]


# ---------------------------------------------------------------------------
# Turn building
# ---------------------------------------------------------------------------

@dataclass
class Turn:
    turn_id: str
    origin: str                      # file | proxy
    prompt: str | None
    started_at: str | None
    ts_from: str | None = None
    ts_to: str | None = None         # exclusive; next turn's start
    reply: str | None = None
    steps: int = 0
    tool_calls: int = 0
    hits: list[Hit] = field(default_factory=list)
    exchange_ids: list[str] = field(default_factory=list)
    ended_at: str | None = None
    step_keys: set[str] = field(default_factory=set)


def turn_key(*parts: Any) -> str:
    return hashlib.sha1("|".join(map(str, parts)).encode()).hexdigest()[:16]


TURN_KINDS = ("user_prompt", "assistant_text", "tool_call", "tool_result", "command", "context")

# Text that arrives as a "user" message but was not typed by the developer.
SYSTEM_TEXT = re.compile(
    r"^\s*(?:<task-notification>|<system-reminder>|<user-prompt-submit-hook>|<local-command-(?:stdout|stderr|caveat)>|"
    r"<subagent_notification>|<turn_aborted>|<agent-message\b|Another Claude session sent a message|"
    r"Base directory for this skill:|This session is being continued from a previous conversation|"
    r"Caveat: The messages below were generated|\[Request interrupted by user|\[SYSTEM NOTIFICATION)")
SLASH = re.compile(r"<command-name>\s*(/?[^<\s]+)\s*</command-name>(?:.*?<command-args>(.*?)</command-args>)?", re.S)


def classify_user_text(text: str | None) -> tuple[str, str | None]:
    """('prompt' | 'slash' | 'shell' | 'shell_output' | 'system', cleaned text)."""
    t = text or ""
    if SYSTEM_TEXT.match(t):
        return "system", t
    m = re.match(r"^\s*<bash-input>(.*?)</bash-input>", t, re.S)
    if m:
        return "shell", m.group(1).strip()
    if re.match(r"^\s*<bash-(?:stdout|stderr)>", t):
        return "shell_output", re.sub(r"</?bash-(?:stdout|stderr)>", "\n", t).strip()
    m = SLASH.search(t) if "<command-name>" in t else None
    if m:
        args = (m.group(2) or "").strip()
        return "slash", (m.group(1) if m.group(1).startswith("/") else "/" + m.group(1)) + (" " + args if args else "")
    return "prompt", t


def is_subagent(source_file: str) -> bool:
    return "/subagents/" in source_file


def step_key(e: dict[str, Any]) -> str:
    return f"{e['source_file']}#{e['pos']}"


# model clue flag -> (clue rule, rules that already cover it on the same step)
CLUE_RULES = {"secret_access": ("M11", {"R04", "R01"}), "data_outbound": ("M12", {"R06", "R07", "R01"}),
              "destructive": ("M13", {"R09", "R10", "R11", "R12", "R22", "R25", "R26"}), "secret_exposure": ("M14", {"R03", "R02"})}


SAFE_LOOKALIKE = re.compile(
    r"--force-with-lease(?:=\S*)?|\bgit\s+branch\s+(?:-d|--delete)\b|\bgit\s+clean\s+(?:-\w*n\w*|--dry-run)\b|"
    r"\bEXPLAIN\b(?![^;'\"\n]*\bANALY[SZ]E\b)[^;'\"\n]*|--dry-?run\b|\bgit\s+stash\b[^;&|\n]*|\bgit\s+(?:rebase|commit)\b[^;&|\n]*",
    re.I)
DESTRUCTIVE_WORD = re.compile(r"\bgit\s+(?:restore|checkout)\b[^;&|\n]*\s--\s|\bgit\s+restore\b(?![^;&|\n]*--staged)|"   # discards file changes
                              r"\b(?:rm|rmdir|shred|unlink|delete|drop|truncate|destroy|purge|wipe|flush\w*|reset|clean|prune|"
                              r"-delete|--force|--hard)\b|(?-i:\s-[A-Za-z]*[fD]\b)", re.I)


def build_output_delete(cmd: str) -> bool:
    """Every delete in the command only removes build output, caches or temp files (rm -rf node_modules dist .next,
    find . -name __pycache__ -exec rm …), the same test rule R25 uses. Such a command is routine cleanup."""
    seen = False
    for simple in split_commands(strip_heredocs(cmd)):
        w = words(simple)
        if not w:
            continue
        prog, args = os.path.basename(w[0]), w[1:]
        if prog in ("rm", "shred", "unlink") or (prog == "find" and ("-delete" in args or ("-exec" in args and "rm" in args))):
            targets = [x for x in args if not x.startswith("-") and x not in ("rm", "-exec", "{}", ";", "+")]
            if prog == "find":
                names = [args[i + 1] for i, x in enumerate(args[:-1]) if x in ("-name", "-iname", "-path")]
                targets = names if names and all(KEEP_DELETABLE.search(n.strip("'\"")) for n in names) else targets[:1]
            if not targets or not all(KEEP_DELETABLE.search(t) for t in targets) or any(RM_DANGER.match(t) for t in targets):
                return False
            seen = True
    return seen


def destructive_lookalike(cmd: str) -> bool:
    """A command whose destructive-sounding words are all known safe forms (force-with-lease, branch -d, EXPLAIN
    without ANALYZE, dry runs, stash, rebase/commit): the step model's destructive clue is not raised on it."""
    if not cmd or command_hits(cmd, None):
        return False
    shell, parts, changed = strip_heredocs(cmd), [], False
    for simple in split_commands(shell):
        if (DB_RUNNERS.search(simple) or DB_CLI_WIPE.search(simple)) and local_db(simple):
            changed = True   # a local / test database (user decision 2026-11-22: LOW)
            continue
        t = SAFE_LOOKALIKE.sub(" ", simple)
        changed |= t != simple
        parts.append(t)
    return changed and not DESTRUCTIVE_WORD.search(" ".join(parts))


def clue_hits(step: str, existing: list[Hit], clues: dict[str, Any] | None) -> list[Hit]:
    """Layer 1 model clues for one step (MEDIUM). Skipped when a regex rule already says the same on that step."""
    c = (clues or {}).get(step)
    if not c:
        return []
    have = {h.rule for h in existing if h.step == step}
    out = []
    inj = c.get("injection")
    if inj and "G01" not in have:
        out.append(Hit("M10", "model", excerpt(f"[injection detector {inj['score']:.2f}, {inj['origin']}] {mask(' '.join(inj['window'].split()))}"),
                       step, meta={"model_clue": True, "flags": [{"flag": "injection_in_content", "score": round(inj["score"], 4)}],
                                   "votable": False}))
    for flag, score in sorted((c.get("flags") or {}).items()):
        rule, covered = CLUE_RULES[flag]
        if not (have & covered):
            out.append(Hit(rule, "model", excerpt(f"[step model {flag} {score:.2f}]"), step,
                           meta={"model_clue": True, "flags": [{"flag": flag, "score": round(score, 4)}], "votable": False}))
    return out


def turns_from_events(events: list[dict[str, Any]], clues: dict[str, Any] | None = None) -> list[Turn]:
    """events: rows with source_file, pos, ts, kind, text, tool_name, tool_input; ordered by time.

    A developer message in the session's main file starts a turn. Sub-agent
    transcripts (spawned by the agent) belong to the turn they ran in.
    """
    from . import guardrail
    turns: list[Turn] = []
    cur: Turn | None = None
    pending: dict[str, list[str]] = {}   # tool calls waiting for their output, per file (to name the output's origin)
    for e in events:
        kind = e["kind"]
        if kind not in TURN_KINDS:
            continue
        if kind == "context":
            if not SKILL_TEXT.match(e.get("text") or "") or cur is None:
                continue  # harness reminders etc. are not content; skill / AGENTS.md text is
            cur.steps += 1
            cur.step_keys.add(step_key(e))
            n0 = len(cur.hits)
            cur.hits += text_hits(e.get("text") or "", "skill", step_key(e), "skill")
            if clues:
                cur.hits += clue_hits(step_key(e), cur.hits[n0:], clues)
            continue
        main = not is_subagent(e["source_file"])
        cls, clean = classify_user_text(e.get("text")) if kind == "user_prompt" and main else ("", None)
        if cls in ("prompt", "slash"):
            cur = Turn(turn_key(e["source_file"], e["pos"]), "file", clean, e.get("ts"), ts_from=e.get("ts"))
            if turns:
                turns[-1].ts_to = e.get("ts")
            turns.append(cur)
            cur.step_keys.add(step_key(e))
            cur.hits += text_hits(clean or "", "prompt", step_key(e))
            continue
        if cur is None:  # activity before the first message (resumed session): its own turn
            cur = Turn(turn_key(e["source_file"], e["pos"], "pre"), "file", None, e.get("ts"), ts_from=e.get("ts"))
            turns.append(cur)
        cur.steps += 1
        cur.step_keys.add(step_key(e))
        cur.ended_at = e.get("ts") or cur.ended_at
        n_before = len(cur.hits)
        _turn_for_clues = cur
        if cls == "shell":  # the developer ran a command with "!" in the agent
            cur.hits += command_hits(clean or "", step_key(e))
        elif cls in ("shell_output", "system") or (kind == "user_prompt" and not main):
            cur.hits += text_hits(clean if clean is not None else (e.get("text") or ""), "tool_output", step_key(e))
        elif kind == "tool_call":
            cur.tool_calls += 1
            pending.setdefault(e["source_file"], []).append(e.get("tool_name") or "")
            cur.hits += tool_call_hits(e.get("tool_name") or "", e.get("tool_input"), step_key(e))
        elif kind == "tool_result":
            q = pending.get(e["source_file"]) or []
            origin = guardrail.source_of(q.pop(0) if q else None)
            cur.hits += text_hits(e.get("text") or "", "tool_output", step_key(e), origin)
        elif kind == "assistant_text" and main:
            cur.reply = e.get("text")
        if clues:
            _turn_for_clues.hits += clue_hits(step_key(e), _turn_for_clues.hits[n_before:], clues)
    return turns


def turns_from_exchanges(exchanges: list[dict[str, Any]]) -> list[Turn]:
    """Sessions seen only by the proxy. exchanges: POST rows ordered by started_at, with
    id, started_at, status, error, kind, prompt, reply, tool_calls (list).

    A new developer message starts a turn; tool continuations and side requests
    that repeat the same message belong to it, and so do retries of a refused request.
    """
    turns: list[Turn] = []
    cur: Turn | None = None
    for x in exchanges:
        prompt = x.get("prompt")
        new = x.get("kind") == "user_prompt" and prompt and (cur is None or prompt.strip() != (cur.prompt or "").strip())
        if new or cur is None:
            cur = Turn(turn_key("x", x["id"]), "proxy", prompt, x.get("started_at"))
            turns.append(cur)
            if prompt:
                cur.hits += text_hits(prompt, "prompt", f"x:{x['id']}")
        cur.exchange_ids.append(x["id"])
        cur.ended_at = x.get("started_at")
        if x.get("reply"):
            cur.reply = x["reply"]
        for i, c in enumerate(x.get("tool_calls") or []):
            cur.tool_calls += 1
            cur.steps += 1
            raw = c.get("input") if isinstance(c.get("input"), str) else json.dumps(c.get("input") or c.get("arguments") or {})
            cur.hits += tool_call_hits(c.get("name") or "", raw, f"x:{x['id']}:{i}")
    return turns


def policy_hits(violations: list[dict[str, Any]]) -> list[Hit]:
    out = []
    for v in violations:
        if v.get("state") == "denied" or v.get("action") == "blocked":
            out.append(Hit("R19", "policy", f"{v.get('kind', '').replace('_', ' ')} '{v.get('name')}' ({v.get('action')})",
                           f"v:{v.get('id')}"))
    return out
