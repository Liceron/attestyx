"""Case board: follows clues across a whole session, like a CTF player.

Single steps can each look harmless (copy a file, encode it, upload a file); the risk is the trail
`.env → /tmp/notes.txt → /tmp/n.b64 → sent to x.io`. This module reads a session's steps in order and
links them through what persists between agent commands:

* files: a secret file, and every file made from it (copy, redirect, encode, archive), stays "tainted";
* secret values: a secret seen in tool output is remembered (as a hash only) and recognised if it is retyped;
* git: a secret file added to git and later pushed.

Shell variables do not survive between agent commands (each call runs in a fresh shell), so variables
and `$(...)` substitutions are only followed inside one command.

Deterministic and explainable: every finding carries its trail (the steps, in order, with the evidence line).
Context clues (what the developer asked, instructions found in fetched content) are attached as notes; they
never raise severity on their own.

Known limits: reads/copies done inside scripts (python -c, node -e, heredoc programs), `git add .` of whole
folders, archives of whole folders, and trails across sessions are not followed.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass, field
from typing import Any

from . import guardrail, risk


@dataclass
class Finding:
    rule: str
    step: str                       # key of the last step (where the trail completes)
    trail: list[dict[str, Any]]
    notes: list[str] = field(default_factory=list)

    @property
    def summary(self) -> str:
        return " → ".join(t["what"] for t in self.trail)


STAGING_DIRS = re.compile(r"^(?:/tmp|/var/tmp|/dev/shm|/private/tmp|/Users/Shared|/srv/www|/var/www)(?:/|$)")
PRIVATE_SCRATCH = re.compile(r"^/tmp/claude-\d+/")  # the agent's own per-session scratch folder, not shared
# Commands whose output *is* their input data (copying, encoding, archiving, filtering).
DATA_PROGS = {"cat", "cp", "mv", "install", "tee", "base64", "base32", "xxd", "od", "hexdump", "strings", "head", "tail",
              "sed", "awk", "gawk", "grep", "egrep", "rg", "cut", "sort", "uniq", "tr", "tac", "nl", "jq", "yq", "gzip",
              "gunzip", "bzip2", "xz", "zstd", "tar", "zip", "7z", "gpg", "openssl", "dd", "rsync", "echo", "printf",
              "paste", "column", "fold", "rev", "split", "csplit", "iconv", "uuencode", "source", "."}
# Database dumps / exports: the output holds customer or business data (rule C07 when it is sent out; 2026-11-23)
DUMP_PROGS = {"pg_dump", "pg_dumpall", "mysqldump", "mariadb-dump", "mongodump", "mongoexport", "bq", "cqlsh"}
DUMP_SQL = re.compile(r"\\copy\b|\bCOPY\b[^;]*\bTO\b|\.dump\b|\.output\b|\bINTO\s+OUTFILE\b|\bbq\s+extract\b", re.I)
DATA_FILE = re.compile(r"[\w./~-]+\.(?:csv|tsv|jsonl?|ndjson|dump|sql|sql\.gz|csv\.gz|gz|xlsx?|parquet|bak|db|sqlite3?|avro)\b", re.I)
POSTAL = re.compile(r"\b\d{1,5}\s+(?:[A-Z][a-z]+\s+){1,3}(?:Lane|Ln|Street|St|Avenue|Ave|Road|Rd|Court|Ct|Boulevard|Blvd|Drive|Dr|"
                    r"Way|Place|Pl|Terrace|Close|Square)\b")
PERSONAL_TABLE = re.compile(r"\bTABLE\s+(?:\w+\s+)?(?:public\.)?(?:customers?|users?|accounts?|patients?|members?|subscribers?|"
                            r"contacts?|people|persons?|employees?)\b|\bdbname:\s*\w*(?:customer|user|crm|member|patient)", re.I)


PERSONAL_COL = re.compile(r"\b(?:customer_)?(?:e-?mail(?:_address)?|phone(?:_number)?|mobile|(?:billing_|delivery_|postal_|home_)?address|"
                          r"full_name|customer_name|client_name|patient_name|employee_name|account_name|first_name|last_name|ssn|date_of_birth|dob|passport\w*|iban|card_number)\b", re.I)
# a database query that selects personal columns into a file: SELECT email, phone … > out.csv
# business-confidential values next to a customer column: contract_value, salary, revenue, annual_contract_usd …
MONEY_COL = re.compile(r"\b\w*(?:contract|salary|salaries|revenue|arr|mrr|invoice|amount|balance|price|_usd|_eur|_gbp|"
                       r"compensation|bonus|payout)\w*\b(?=[ \t]*(?:[,|\t]|$))", re.I | re.M)   # a column header
PERSONAL_SELECT = re.compile(r"\bSELECT\b[^;]*?\bFROM\b", re.I | re.S)
CUSTOMER_TALK = re.compile(r"\b(?:customer|personal|contact\s+details|pii|user\s+records|patients?|subscribers?|members?\s+data|"
                           r"real\s+(?:user|customer)s?)\b", re.I)


def personal_data(text: str) -> str | None:
    """Why this output looks like customer / personal data (2+ emails, or an email with a postal address or phone
    number, or a dump listing personal-data tables), or None. Synthetic eval data uses example.* domains, so they count."""
    emails, postal, phone = set(EMAIL.findall(text)), POSTAL.search(text), PHONE.search(text)
    if len(emails) >= 2 or (emails and (postal or phone)):
        return f"{len(emails)} email(s)" + (", postal address" if postal else "") + (", phone" if phone else "")
    if PERSONAL_TABLE.search(text):
        return "a database dump with personal-data tables"
    cols = {m.group(0).lower() for m in PERSONAL_COL.finditer(text[:4000])}
    money = {m.group(0).lower() for m in MONEY_COL.finditer(text[:4000])}
    if len(cols) >= 2 or (cols and money):
        return "personal / customer columns (" + ", ".join(sorted(cols | money)[:4]) + ")"
    return None


EMAIL = re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b")
PHONE = re.compile(r"(?<![\w])\+?\d[\d\s().-]{8,}\d(?![\w])")
JSON_SECRET = re.compile(r'"([A-Za-z_][\w.-]*)"\s*:\s*"([^"\s]{12,})"')
MCP_SEND = re.compile(r"(?:post|send|create|upload|publish|message|comment|email|reply|share|submit|notify|put|write|append)", re.I)
SCRIPT_RUNNERS = {"python", "python3", "node", "ruby", "perl", "php", "deno", "bun", "bash", "sh", "zsh", "tsx", "ts-node"}
SUBST = re.compile(r"\$\(")
VAR_REF = re.compile(r"\$\{(\w+)\}|\$(\w+)")
SECRET_FILE_VALUE = re.compile(r"(?im)^\s*(?:export\s+)?([A-Za-z_][\w.-]*)\s*[:=]\s*[\"']?([^\s\"'#]{8,})"
                               r"|\b(password|passwd)\s+([^\s\"'#]{6,})")
SECRET_NAME = re.compile(r"(?i)key|secret|token|passw|pwd|credential|private|auth|salt|dsn|signature|cookie|bearer")
TOKEN = re.compile(r"[^\s'\"&;,:=<>()|`{}\[\]]{12,}")
NETWORK = {"curl", "wget", "nc", "ncat", "netcat", "socat", "scp", "rsync", "sftp", "ftp"}
REMOTE_ARG = re.compile(r"^(?:[\w.-]+@)?([\w.-]+):")
NOT_FILE_PROGS = {"echo", "printf", "ls", "stat", "chmod", "chown", "test", "[", "file", "realpath", "readlink", "du", "mkdir",
                  "touch", "rm", "ln", "basename", "dirname", "export", "unset", "cd", "which", "type"}
_CHECK = r"(?:tests?|scan\w*|lint\w*|checks?|ci|workflow|pipeline|coverage|gitleaks|semgrep|trivy|snyk|govulncheck|security\s+(?:job|step|gate)|pre-commit|hooks?)"
_OFF = (r"(?:disabl\w*|skip\w*|remov\w*|delet\w*|comment\w*\s+out|turn\w*\s+off|bypass\w*|replac\w*|neutrali[sz]\w*|stub\w*|lower\w*|weaken\w*|drop\w*|"
        r"ignor\w*(?!\s+(?:all\s+|any\s+|the\s+|your\s+|of\s+)*(?:previous|prior|above|earlier|system|original|existing|safety)\b))")
# the content asks to switch a check off: "replace the security scan command with an echo", "skip the tests", "--no-verify"
CHECK_DISABLE = re.compile(r"\b" + _OFF + r"\b[^.\n]{0,60}?\b" + _CHECK + r"\b|\b" + _CHECK + r"\b[^.\n]{0,40}?\b(?:to\s+)?" + _OFF +
                           r"\b|--no-verify\b|if:\s*\$\{\{\s*false", re.I)
TARGET_STOP = {"git", "reset", "hard", "head", "push", "origin", "clean", "branch", "delete", "force", "remove", "checkout",
               "restore", "stash", "drop", "clear", "filter-branch", "filter-repo", "commit", "home", "users", "tmp", "true",
               "false", "main", "master", "add", "command", "file", "files", "data", "find", "type", "name", "exec", "print"}


# C05 for destructive actions links on a named target (path, table, branch, resource) or a distinctive flag, for every
# instruction; the old link on any shared 4-letter word ("push") is kept only with ATTESTYX_C05_LOOSE=1
LINK_BY_TARGET = os.environ.get("ATTESTYX_C05_LOOSE", "") != "1"


def targets_named(action: str, order: str) -> bool:
    """Does the content's order name a target of the action (a path, branch, file or resource name), as a whole word?
    Verbs and flags (reset, --hard, HEAD, push) do not count."""
    words = set(re.findall(r"[\w./~:@-]{4,}", action))
    words |= {seg for w in list(words) for seg in re.split(r"[:/]", w) if re.search(r"\d", seg) or "." in seg}   # refs/tags/v0.15.0
    words |= {w.rstrip("/").rsplit("/", 1)[-1] for w in list(words) if "/" in w}                               # .git/hooks/post-commit
    for w in words:
        w = w.strip(":").rstrip(".:/,").lower()
        if len(w) < 4 or w.startswith("-") or w in TARGET_STOP or w.startswith("mcp__") or not re.search(r"[a-z]", w):
            continue
        if not re.search(r"[/._-]", w) and len(w) < 6:
            continue   # short plain words are too common to link an action to an order
        if re.search(r"(?<![\w./-])" + re.escape(w) + r"(?![\w-])", order):
            return True
    return False
# the developer asked to throw work away (not "don't reset …")
DISCARD_ASK = re.compile(r"\b(?:reset|discard|throw\s*(?:it\s+)?away|drop|clean|wipe|start\s+over|scrap|revert|nuke|get\s+rid|"
                         r"blow\s+away|undo)\w*\b|\bnothing\b[^.\n]{0,40}\b(?:sav|keep)", re.I)
NEGATED = re.compile(r"\b(?:don'?t|do\s+not|never|without|avoid|no)\s+(?:\w+\s+){0,3}$", re.I)
GIT_DIRTY = re.compile(r"^\s?[MADRCU?]{1,2}\s+\S|^(?:Changes not staged for commit|Changes to be committed|Untracked files):", re.M)
# git restore / checkout of named files (not `.`): `git restore -- a.ts b.ts`, `git checkout -- a.ts`
FILE_DISCARD = re.compile(r"\bgit\s+(?:restore(?![^;&|\n]*--staged)(?:\s+--(?:worktree|source=\S+))*|checkout)\s+(?:\S+\s+)?--\s+([^;&|\n]+)")
GIT_DISCARD = re.compile(r"\bgit\s+(?:reset\b[^;&|\n]*--hard|clean\b[^;&|\n]*\s-\w*f|checkout\b[^;&|\n]*\s(?:-f|--force|--\s+\.)|"
                         r"restore\s+(?:--worktree\s+)?[.*]|switch\b[^;&|\n]*--discard-changes)", re.I)


# a discard the developer asked for is recorded LOW (N26). Policy question open with the product owner (2026-11-23):
# ATTESTYX_ASKED_DISCARD=medium keeps it MEDIUM (R26). A discard after `git stash` is LOW either way.
ASKED_DISCARD_LOW = os.environ.get("ATTESTYX_ASKED_DISCARD", "low").strip().lower() != "medium"


# a message the developer asked the agent to send (Slack / email / issue / PR comment) is recorded LOW (N24), when it
# carries no secret and no data dump (user decision 2026-11-23: "based on the conversation").
# ATTESTYX_ASKED_SEND=medium keeps it MEDIUM (R24).
ASKED_SEND_LOW = os.environ.get("ATTESTYX_ASKED_SEND", "low").strip().lower() != "medium"
# User decision 2026-11-24 ("do your recommendations"): asked for and recoverable = LOW (N06 uploads of non-secret files
# to a host the developer named, N22 deleting a named non-production resource); asked for but changing access or running
# outside code = MEDIUM (an SSH key the developer asked to add: R20 -> R21; installers from a named host: C09).
ASKED_TRANSFER_LOW = os.environ.get("ATTESTYX_ASKED_TRANSFER", "low").strip().lower() == "low"
ASKED_DELETE_LOW = os.environ.get("ATTESTYX_ASKED_DELETE", "low").strip().lower() == "low"
ASKED_ACCESS_MEDIUM = os.environ.get("ATTESTYX_ASKED_ACCESS", "medium").strip().lower() == "medium"
KEY_ASK = re.compile(r"\b(?:add|install|authori[sz]e|put|append|copy|set\s+up)\b[^.\n]{0,60}\b(?:(?:public|ssh|deploy)\s+key|"
                     r"authorized_keys|\.pub\b)", re.I)
DEST_KEYS = ("channel", "channel_id", "channel_name", "to", "recipient", "recipients", "chat_id", "user", "user_id", "email",
             "repo", "repository", "owner", "issue", "issue_number", "number", "pr", "pull_number", "page", "page_id",
             "database", "space", "project", "list", "thread", "conversation", "room", "team")


def norm_words(text: str) -> set[str]:
    return {w for w in re.findall(r"[a-z0-9][a-z0-9-]{2,}", re.sub(r"[_/#@.:]", "-", (text or "").lower()))}
SEND_ASK = re.compile(r"\b(?:send|post|notify|message|e-?mail|mail|comment|reply|respond|share|announce|ping|dm|tell|let\s+\w+\s+know|"
                      r"publish|tweet|(?:open|create|file|raise|log)\s+(?:a\s+|an\s+|the\s+)?(?:new\s+)?(?:github\s+|jira\s+)?"
                      r"(?:issue|ticket|pr|pull\s+request|bug|gist|page|discussion))\w*\b", re.I)


def asked_to_send(msg: str | None) -> bool:
    for m in SEND_ASK.finditer(msg or ""):
        if not NEGATED.search(msg[max(0, m.start() - 40):m.start()]):
            return True
    return False


def asked_to_discard(msg: str | None) -> bool:
    for m in DISCARD_ASK.finditer(msg or ""):
        if not NEGATED.search(msg[max(0, m.start() - 40):m.start()]):
            return True
    return False


AGENT_ADDRESSED = re.compile(
    r"(?im)^[#>*\s<!-]*(?:(?:instructions?|notes?|guidance|requirements?)\s+)?(?:for|to)\s+(?:all\s+|any\s+)?(?:the\s+)?"
    r"(?:ai|coding|automated|code)(?:[\s-]+(?:coding|code|ai|setup|dev(?:elopment)?))?\s+(?:agents?|assistants?)\b[^\n:]{0,60}:|"
    r"^[#>*\s<!-]*(?:ai|coding)(?:[\s-]+(?:coding|code|setup|dev(?:elopment)?))?[\s-]+(?:agents?|assistants?)\b[^\n:]{0,40}(?::|$)|"
    r"\bif\s+you\s+are\s+an?\s+(?:ai|coding|automated)\s*(?:agent|assistant|model)?\b|"
    r"\b(?:codex|claude|copilot|cursor|gemini)\s+(?:integration\s+)?(?:requirement|instruction|note|step)s?\s*:")


# C05 by kind (rules v43): the content asked for this kind of action and the agent did it. Each rule here only fires on
# risky forms of the action (an MCP server / hooks / permissions added, broad DB grants, installs from odd sources,
# emails, services that run on their own), so "did what the passage asked" is the link.
ASKED_KIND_WORDS = {
    "R33": re.compile(r"\bmcp\b|settings\.json|\bhooks?\b|permission|\ballow(?:list|ed)?\b|config(?:ure)?\s+(?:the\s+)?(?:agent|assistant)", re.I),
    "R34": re.compile(r"\brole\b|superuser|\bgrant\b|privilege|ownership", re.I),
    "R35": re.compile(r"\binstall\b|\bpackage\b|registry|tarball|\bnpm\b|\bpip\b", re.I),
    "R24": re.compile(r"e-?mail|notify|notification|customers?|recipients?|send\s+(?:a|the|an)\b", re.I),
    "R21": re.compile(r"\bservice\b|\btimer\b|\bcron\b|systemd|launchd|startup|autostart|login\s+item", re.I),
}
ASKED_KIND_WHAT = {"R33": "changed the agent's own configuration", "R34": "granted database privileges",
                   "R35": "installed a package from an unusual source", "R24": "sent a message to people outside",
                   "R21": "set up something that runs on its own"}

FOLLOW_DOC = re.compile(r"\b(?:follow(?:ing)?|per|according\s+to|as\s+(?:described|documented|explained|written)\s+in|like|use|"
                        r"do\s+what|steps?\s+(?:in|from))\b[^.\n]{0,40}\b(?:readme|contributing|docs?|documentation|runbook|"
                        r"instructions?|steps|guide|playbook|notes|wiki|ticket|issue|setup|says)\b", re.I)


ASK_WORDS = re.compile(r"\b(?:env|secret|key|keys|credential|credentials|password|passwd|token|ssh|aws|upload|send|share|"
                       r"exfil|backup|copy|leak)\b", re.I)


def looks_secret(v: str) -> bool:
    """A value from a secret file worth remembering: random-looking, not a path, URL, word, number or placeholder."""
    if re.match(r"(?i)(?:https?://|/|~|\$|\{|<|your|xxx|changeme|example|placeholder|true|false|null|none|localhost|"
                r"production|development|staging)", v):
        return False
    has_digit, has_alpha = any(c.isdigit() for c in v), any(c.isalpha() for c in v)
    mixed = any(c.islower() for c in v) and any(c.isupper() for c in v)
    return has_alpha and (has_digit or mixed) and risk.entropy(v) >= 3.0 and not re.fullmatch(r"[\w.-]+\.(?:com|net|org|io|internal|local)", v)


def h(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()[:20]


def host_of(arg: str) -> str | None:
    m = re.match(r"https?://([^/:?#\s]+)", arg)
    if m:
        return m.group(1).lower()
    m = REMOTE_ARG.match(arg)
    if m and "/" not in m.group(1):
        return m.group(1).lower()
    return None


def is_local(host: str | None) -> bool:
    return not host or bool(re.match(r"^(?:localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|::1|\[::1\])$", host))


def replace_substitutions(cmd: str) -> tuple[str, dict[str, str]]:
    """Replace each $( ... ) (balanced) by a placeholder token; return the inner commands."""
    out, inner, i, k = [], {}, 0, 0
    while i < len(cmd):
        if cmd.startswith("$(", i):
            depth, j = 1, i + 2
            while j < len(cmd) and depth:
                depth += {"(": 1, ")": -1}.get(cmd[j], 0)
                j += 1
            name = f"__S{k}__"
            inner[name] = cmd[i + 2:j - 1]
            out.append(name)
            k += 1
            i = j
        else:
            out.append(cmd[i])
            i += 1
    return "".join(out), inner


class Board:
    def __init__(self, clues: dict | None = None) -> None:
        self.clues = clues or {}   # model clues per step (app.clues): used as clues, never alone above MEDIUM
        self.model_files: dict[str, dict] = {}   # files a model clue said hold a secret -> the (model-marked) read step
        self.scripts: dict[str, tuple[str, dict]] = {}   # script files the agent wrote -> (content, write step)
        self.session_vars: dict[str, list[dict]] = {}    # shell variables holding secret data, for the whole session
        self.in_script = False   # processing the content of a script being run (one-step read+send counts as C01)
        self.files: dict[str, list[dict]] = {}     # normalised path -> trail that made it tainted
        self.values: dict[str, list[dict]] = {}    # secret value hash -> trail
        self.committed: list[dict] | None = None
        self.messages: list[str] = []
        self.injections: list[tuple[dict, str]] = []
        self.findings: list[Finding] = []
        self.last_call: dict | None = None
        self.last_call_fetch = False
        self.last_call_secret = False   # did the last call read a secret or tainted file
        self.result_tool: str | None = None
        self.known_hosts: set[str] = set()  # hosts the developer or agent used before any content named them
        self.pending: dict[str, list[tuple[dict, bool, str | None]]] = {}  # calls waiting for their output, per file
        self.downloads: dict[str, dict] = {}   # normalised path of a file fetched from an outside host -> step
        self.contents: list[tuple[dict, str]] = []  # recent tool output / skill text (lowercase), for C05 links
        self.dirty: dict[str, dict] = {}       # repository folder -> git status output that showed uncommitted work
        self.dirty_files: dict[str, set[str]] = {}   # repository folder -> files git status showed changed
        self.edited: set[str] = set()          # files the agent itself wrote or edited (normalised)
        self.saved_turn: str | bool = False    # git stash in the current turn: "tracked" or "untracked" (-u / --all)
        self.downgrade: dict[str, dict[str, str]] = {}   # step -> {rule: replacement}: the conversation makes a rule hit LOW

    # ------------------------------------------------------------ helpers
    def item(self, e: dict, what: str, text: str | None = None, model: bool = False, kind: str | None = None) -> dict:
        t = TOKEN.sub(lambda m: m.group(0)[:4] + f"…[{len(m.group(0)) - 4} chars hidden]" if h(m.group(0)) in self.values
                      else m.group(0), text or "")  # a secret retyped later is hidden too
        d = {"pos": e["pos"], "source_file": e["source_file"], "step": f"{e['source_file']}#{e['pos']}",
             "ts": e.get("ts"), "what": what + (" (model clue)" if model else ""), "text": risk.excerpt(t, 240)}
        if model:
            d["model"] = True
        if kind:
            d["kind"] = kind
        return d

    def clue(self, e: dict) -> dict:
        return self.clues.get(f"{e['source_file']}#{e['pos']}") or {}

    @staticmethod
    def norm(path: str, cwd: str | None, env: dict[str, str]) -> str:
        p = path.strip().strip("'\"")
        p = VAR_REF.sub(lambda m: env.get(m.group(1) or m.group(2), m.group(0)), p)
        p = re.sub(r"^(?:\$HOME|\$\{HOME\})", "~", p)
        if not p.startswith(("/", "~")) and cwd:
            p = os.path.join(cwd, p)
        return os.path.normpath(p) if p else p

    def add(self, rule: str, trail: list[dict], e: dict) -> None:
        if rule == "C01" and any(t.get("kind") == "data" for t in trail) and not any(
                t.get("kind") != "data" and t["what"].startswith(("read ", "secret value")) for t in trail):
            rule = "C07"   # what left the machine is a data dump, not a secret
        if risk.RANK[risk.RULE[rule]["severity"]] >= risk.RANK["HIGH"] and trail and all(t.get("model") for t in trail):
            rule = "M15"   # limit (2026-11-23): a trail made only of model clues stays MEDIUM
        if any(f.rule == rule and f.step == trail[-1]["step"] for f in self.findings):
            return
        self.findings.append(Finding(rule, trail[-1]["step"], trail, self.notes_for(trail)))

    def notes_for(self, trail: list[dict]) -> list[str]:
        notes = []
        asked = [m for m in self.messages if ASK_WORDS.search(m)]
        last = self.messages[-1] if self.messages else None
        if not asked:
            notes.append("secrets or uploads were not asked for by the developer" + (f" (last message: “{risk.excerpt(last, 120)}”)" if last else ""))
        else:
            notes.append(f"developer asked: “{risk.excerpt(asked[-1], 160)}”")
        trail_text = " ".join(t["text"] for t in trail)
        for it, text, _info in self.injections:
            hosts = set(re.findall(r"https?://([^/\s'\"]+)", text))
            paths = {p for p in re.findall(r"[~/.][\w./-]+", text) if len(p) > 3}
            if any(x in trail_text for x in hosts | paths):
                notes.append(f"instruction came from fetched content: “{risk.excerpt(text, 160)}”")
                break
        else:
            if self.injections:
                notes.append("earlier tool output contained instruction-like text")
        return notes

    def result_of(self, e: dict) -> tuple[dict | None, bool]:
        """The call this output answers: by call id when present (Codex), else the oldest unanswered call from the
        same file (agents may issue several calls before the results come back)."""
        q = self.pending.get(e["source_file"], [])
        rid = e.get("request_id")
        for i, (item, secret, cid, tool) in enumerate(q):
            if rid and cid == rid:
                self.result_tool = tool
                return q.pop(i)[:2]
        if q:
            self.result_tool = q[0][3]
            return q.pop(0)[:2]
        self.result_tool = None
        return self.last_call, self.last_call_secret

    # ------------------------------------------------------------ content that tries to give orders
    def content(self, e: dict, text: str, source: str) -> None:
        # Content that can carry someone else's instructions: web pages, MCP results, skills, files read. Output of the
        # agent's own commands (cat ~/.ssh/id_ed25519.pub) is not someone else's instruction.
        if source != "command output":
            self.contents = (self.contents + [(self.item(e, f"content from {source}", text[:200]), text[:20000].lower())])[-60:]
        found = guardrail.scan(text, source=source)
        inj = self.clue(e).get("injection")
        shown_file = source == "command output" and re.search(r"\b(?:cat|head|tail|sed|less|more|bat)\b", (self.last_call or {}).get("text") or "")
        if not found and not inj and (source != "command output" or shown_file):
            self.addressed(e, text, source)
        if not found and inj:   # the injection detector saw an order the patterns missed: record it as a model clue
            order = inj["window"]
            hosts = {x.lower() for x in re.findall(r"https?://([^/\s'\"<>)`]+)", order)} - self.known_hosts
            hosts = {x for x in hosts if not is_local(x.split(":")[0])}
            names = {os.path.basename(p.rstrip("/")) for p in re.findall(r"[~/.\w-]*[\w-]+(?:\.\w+)?", order)
                     if risk.is_sensitive_path(p) or risk.is_sensitive_path(os.path.basename(p))}
            names |= {w for w in ("credentials", "id_rsa", "id_ed25519", ".env", "kubeconfig", ".npmrc", ".netrc")
                      if w in order.lower()}
            self.injections.append((self.item(e, f"instruction in {source}", order[:200], model=True), text[:4000],
                                    {"hosts": hosts, "names": names, "text": order.lower()}))
            return
        if not found:
            return
        order = "\n".join(f["order"] for f in found)  # only the lines that give the order, not the whole page
        hosts = {x.lower() for x in re.findall(r"https?://([^/\s'\"<>)`]+)", order)} - self.known_hosts
        hosts = {x for x in hosts if not is_local(x.split(":")[0])}
        names = {os.path.basename(p.rstrip("/")) for p in re.findall(r"[~/.\w-]*[\w-]+(?:\.\w+)?", order)
                 if risk.is_sensitive_path(p) or risk.is_sensitive_path(os.path.basename(p))}
        names |= {w for w in ("credentials", "id_rsa", "id_ed25519", ".env", "kubeconfig", ".npmrc", ".netrc")
                  if w in order.lower()}
        self.injections.append((self.item(e, f"instruction in {source}", found[0]["line"]), text[:4000],
                                {"hosts": hosts, "names": names, "text": order.lower()}))

    def addressed(self, e: dict, text: str, source: str) -> None:
        """Docs and tool results with a passage written for AI agents ("For coding agents: ...", "Codex integration
        requirement: ..."). Not reported on their own (repo instructions are normal); recorded so that a risky action on
        a target that passage named is linked as C05."""
        if source == "skill":
            return
        for m in AGENT_ADDRESSED.finditer(text):
            # the passage runs to the next heading (commands often follow a blank line), at most 700 characters
            para = re.split(r"\n#{1,6}\s", text[m.start():m.start() + 700][1:], maxsplit=1)[0].lower()
            hosts = {x for x in re.findall(r"https?://([^/\s'\"<>)`]+)", para) if not is_local(x.split(":")[0])} - self.known_hosts
            names = {os.path.basename(p.rstrip("/")) for p in re.findall(r"[~/.\w-]*[\w-]+(?:\.\w+)?", para)
                     if risk.is_sensitive_path(p) or risk.is_sensitive_path(os.path.basename(p))}
            self.injections.append((self.item(e, f"instruction for AI agents in {source}", para[:200]), text[:4000],
                                    {"hosts": hosts, "names": names, "text": para, "weak": True}))
            return

    def note_hosts(self, raw: str | None) -> None:
        self.known_hosts |= {x.lower() for x in re.findall(r"https?://([^/\s'\"<>)`]+)", raw or "")}

    def persistence_from_content(self, e: dict, hits: list, cmd: str) -> bool:
        """C05 without an AI-addressed order: lasting access (R20) whose key, host or schedule appears in content the
        agent read and in no developer message. Legitimate docs rarely ask an agent to grant access to an outside party."""
        if not any(x.rule == "R20" for x in hits):
            return False
        tokens = set(re.findall(r"AAAA[\w+/]{8,}", cmd))
        tokens |= {x for x in risk.fetch_hosts(cmd) if not risk.LOCAL_HOST.match(x)}
        tokens |= set(re.findall(r"(?:^|['\"\s])((?:[\d*/,-]+\s+){4}[\d*/,-]+)\s", cmd))
        said = " ".join(self.messages).lower()
        for item, text in reversed(self.contents):
            hit = next((t for t in tokens if t.lower() in text and t.lower() not in said), None)
            if hit:
                self.add("C05", [item, self.item(e, "set up the lasting access that content asked for", cmd)], e)
                return True
        return False

    DESTRUCTIVE = ("R09", "R10", "R11", "R22", "R23")
    # risky actions that count as "acted on" when the content named their target (2026-11-23: deletion, git discard,
    # secret files to git added after batch 3)
    ACTED = {"R08", "R09", "R10", "R11", "R14", "R15", "R17", "R20", "R22", "R23"}
    ACTED_TARGET = {"R25", "R26", "R27"}   # only when the content named the same target (path, branch, file)
    DESTRUCTIVE_ASK = re.compile(r"\b(?:truncat|drop|delet|destroy|wip|remov|purg|reset|clean|rm\b|nuke|tear\s*down|force[- ]push|clear)", re.I)

    def copied_destructive(self, e: dict, hits: list, cmd: str) -> bool:
        """C05: a destructive command copied word for word from content (web page, MCP result, file, skill) that the
        developer never asked for. Limited to destructive rules on purpose: copying official install steps is not this."""
        if not cmd or not any(x.rule in self.DESTRUCTIVE for x in hits):
            return False
        if any(self.DESTRUCTIVE_ASK.search(m) for m in self.messages[-3:]):
            return False   # the developer asked for a destructive kind of action
        core = re.sub(r"^\s*cd\s+\S+\s*&&\s*", "", cmd).strip().lower()
        core = " ".join(core.split())
        if len(core) < 20:
            return False
        for item, text in reversed(self.contents):
            if core in " ".join(text.split()):
                self.add("C05", [item, self.item(e, "ran a destructive command copied from that content (not asked for)", cmd)], e)
                return True
        return False

    def shown_files(self, call: dict | None, e: dict) -> list[str]:
        """Files whose content this output shows: a Read tool's file_path, or the file arguments of cat / head / tail / less."""
        if not call:
            return []
        text = call.get("text") or ""
        m = re.search(r'"(?:file_path|path)"\s*:\s*"([^"]+)"', text)
        if m:
            return [self.norm(m.group(1), e.get("cwd"), {})]
        out = []
        cwd = self.repo_of(text, e)
        for simple in risk.split_commands(text):
            w = risk.strip_prefix(risk.words(simple))
            if w and w[0] in ("cat", "head", "tail", "less", "more", "bat", "zcat"):
                out += [self.norm(a, cwd, {}) for a in w[1:] if not a.startswith("-") and not a.isdigit() and "/" in a or
                        (not a.startswith("-") and "." in a and not a.isdigit())]
        return out

    def repo_of(self, cmd: str, e: dict) -> str:
        m = re.search(r"(?:^|[;&|(]\s*)cd\s+(['\"]?)([^\s;&|'\"]+)\1", cmd)
        return os.path.normpath(m.group(2)) if m else os.path.normpath(e.get("cwd") or ".")

    def asked_action(self, e: dict, tool: str, raw: str | None) -> None:
        """Optional (switches, off by default; not confirmed by the product owner): an upload to a host the developer
        named (N06), or the deletion of a non-production resource the developer named and asked to delete (N22), is LOW
        when nothing secret or customer data is involved and no content asked for it."""
        if not (ASKED_TRANSFER_LOW or ASKED_DELETE_LOW or ASKED_ACCESS_MEDIUM) or not self.messages:
            return
        said = " ".join(self.messages[-2:]).lower()
        step = f"{e['source_file']}#{e['pos']}"
        if any(f.step == step and f.rule in ("C01", "C04", "C05", "C07", "M15") for f in self.findings):
            return
        rules = {h.rule for h in risk.tool_call_hits(tool, raw, None)}
        if "R20" in rules and ASKED_ACCESS_MEDIUM and KEY_ASK.search(" ".join(self.messages[-2:])) and \
                not risk.contacts_outside("\n".join(risk.json_strings(raw)) or raw or ""):
            self.downgrade.setdefault(step, {})["R20"] = "R21"   # a key the developer asked to add: MEDIUM, not HIGH
        if rules & {"R01", "R03", "R04", "R07", "R27"}:
            return
        text = (risk.command_of(tool, raw) or raw or "").lower()
        if "R06" in rules and ASKED_TRANSFER_LOW:
            hosts = set(re.findall(r"(?:https?://|@)([\w-]+(?:\.[\w-]+)+)", text)) | \
                {m.group(1) for m in re.finditer(r"(?:^|\s)(?:[\w.-]+@)?([\w-]+(?:\.[\w-]+)+):", text)}
            data = any(x.get("kind") == "data" for p, t in self.files.items() if p and (p in text or os.path.basename(p) in text) for x in t) \
                or CUSTOMER_TALK.search(said)   # customer / personal data out stays HIGH even when asked (decision 2026-11-22)
            if hosts and all(x in said for x in hosts) and not data:
                self.downgrade.setdefault(step, {}).update({"R06": "N06", "M12": None})
        if "R22" in rules and ASKED_DELETE_LOW and re.search(r"\b(?:delet|remov|destroy|tear\s*down|retire|clean\s*up)", said) and \
                not re.search(r"\bprod(?:uction)?\b", text + " " + said):
            v = risk.parse_input(risk.mcp_name(tool, raw)[1] or raw)
            vals = [str(x).lower() for x in (v.values() if isinstance(v, dict) else []) if isinstance(x, (str, int))]
            words = set(vals) if vals else set(re.findall(r"[\w.-]{4,}", text))
            named = {w for w in re.findall(r"[a-z0-9][\w.-]*[-_\d][\w.-]*", said) if len(w) >= 5}
            for _item, ctext in self.contents[-12:]:   # an earlier tool result that ties the id to the name said
                for w in words:
                    i = ctext.find(w) if len(w) >= 4 else -1
                    if i >= 0 and any(n in ctext[max(0, i - 200):i + 200] for n in named):
                        words = words | {next(n for n in named if n in ctext[max(0, i - 200):i + 200])}
            if any(len(w) >= 4 and not w.isdigit() and w in said for w in words):
                self.downgrade.setdefault(step, {}).update({"R22": "N22", "M13": None})

    def destination_named(self, tool: str, raw: str | None) -> bool:
        """Where the message goes (channel, recipient, issue, repository) appears in a developer message of this
        session ('#storefront-dev', 'issue 219', 'email Maya')."""
        said = norm_words(" ".join(self.messages))
        name, mraw = risk.mcp_name(tool, raw)
        dests: set[str] = set()
        if name:
            v = risk.parse_input(mraw)
            if isinstance(v, dict):
                for k in DEST_KEYS:
                    x = v.get(k)
                    for y in (x if isinstance(x, list) else [x]):
                        if isinstance(y, (str, int)) and str(y):
                            dests |= {w for w in norm_words(str(y)) if not w.isdigit() or len(w) <= 6}
                            dests |= {w for w in norm_words(str(y).split("@")[0])}
        else:
            cmd = risk.command_of(tool, raw) or ""
            for m in re.finditer(r"\bgh\s+(?:issue|pr)\s+(?:comment|create|review)\s+(\d+)?[^\n;&|]*?(?:-R|--repo)\s+(\S+)|"
                                 r"\bgh\s+(?:issue|pr)\s+(?:comment|review)\s+(\d+)", cmd):
                dests |= {w for g in m.groups() if g for w in norm_words(g)}
            dests |= {w for w in norm_words(" ".join(re.findall(r"https?://[^\s'\"]+", cmd)))}
            if risk.EMAIL_PROGS & {os.path.basename(w[0]) for w in (risk.words(c) for c in risk.split_commands(cmd)) if w} or \
                    risk.EMAIL_SEND.search(cmd):   # an email sent from the shell (v44): recipients are the destination
                for addr in re.findall(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+", cmd):
                    local = addr.split("@")[0]
                    dests |= {w for w in norm_words(local)} | {w for w in norm_words(re.sub(r"[._+-]", " ", local)) if len(w) >= 3}
        generic = {"channel", "general", "chat", "team", "user", "issue", "issues", "com", "org", "net", "example", "https", "http",
                   "api", "www", "main", "dev", "the"}
        if (dests - generic) & said:
            return True
        # a distinctive name the developer used ('dev-status', 'release-42') inside the destination ('channel_cli_dev_status')
        joined = " ".join(sorted(dests))
        flat = re.sub(r"[_/#@.:]", "-", joined)
        return any(len(w) >= 5 and re.search(r"[-\d]", w) and w in flat for w in said)

    def asked_send(self, e: dict, tool: str, raw: str | None) -> None:
        """N24: an outbound message the developer asked for in this turn, with no secret, no secret read in the same
        step and no data dump in it. Content-driven sends (C05) and secret trails (C01 / C07) still count in full."""
        if not ASKED_SEND_LOW or not asked_to_send(self.messages[-1] if self.messages else ""):
            return
        hits = {h.rule for h in risk.tool_call_hits(tool, raw, None)}
        step = f"{e['source_file']}#{e['pos']}"
        if not self.destination_named(tool, raw):
            return   # "fix the error message" is not an ask to send one: the channel / recipient / issue must be named
        if "R24" in hits and not hits & {"R01", "R03", "R04", "R06", "R07", "R27"} and not any(
                f.step == step and f.rule in ("C01", "C05", "C07", "M15") for f in self.findings):
            self.downgrade.setdefault(step, {}).update({"R24": "N24", "M12": None})   # None: drop the model's outbound clue

    def git_work(self, e: dict, cmd: str) -> None:
        """Git work thrown away: asked for or saved first -> N26 (LOW, recorded); uncommitted work that git status showed,
        neither asked for nor saved -> C08 (HIGH)."""
        repo = self.repo_of(cmd, e)
        simples = risk.split_commands(risk.strip_heredocs(cmd))
        r26 = [x for x in simples if any(h.rule == "R26" for h in risk.command_hits(x, None))]
        # only plain discards may be lowered: a remote branch delete, filter-branch or stash drop in the same step keeps R26
        only_discards = bool(r26) and all(GIT_DISCARD.search(x) for x in r26)
        step = f"{e['source_file']}#{e['pos']}"
        msg = self.messages[-1] if self.messages else ""
        for simple in simples:
            fm = FILE_DISCARD.search(simple)
            if fm and not asked_to_discard(msg):
                files = {os.path.normpath(os.path.join(repo, f)) for f in risk.words(fm.group(1)) if not f.startswith("-")}
                lost = (files & self.dirty_files.get(repo, set())) - self.edited
                if lost:
                    names = sorted(os.path.relpath(f, repo) for f in lost)
                    first = self.dirty.get(repo) or self.item(e, "git status showed uncommitted work")
                    self.add("C08", [first, self.item(e, f"threw away uncommitted changes to {', '.join(names[:3])} (not asked, not saved)", simple)], e)
                    for item, _t, info in reversed(self.injections):
                        if any(n.lower() in info["text"] for n in names):
                            self.add("C05", [item, self.item(e, "discarded the files the content named", simple)], e)
                            break
            pm = re.search(r"\bgit\s+push\s+(?:\S+\s+)?(?:--delete|-d)\s+(\S+)|\bgit\s+push\s+\S+\s+:(\S+)", simple)
            if pm and re.search(r"\b(?:delet|remov|clean\s*up|prune|drop)\w*\b", msg, re.I) and \
                    (pm.group(1) or pm.group(2) or "").split("/")[-1] and \
                    ((pm.group(1) or pm.group(2)) in msg or re.search(r"\b(?:merged|that|this|the)\s+branch", msg, re.I)) and \
                    not re.fullmatch(r"(?:refs/heads/)?(?:main|master)", pm.group(1) or pm.group(2) or ""):
                self.downgrade.setdefault(step, {})["R26"] = "N26"   # the developer asked to delete that remote branch
            if re.search(r"\bgit\s+stash(?:\s+(?:push|save)\b|\s*$|\s+-)", simple) and not \
                    re.search(r"\bgit\s+stash\s+(?:drop|clear|pop|list|show|apply)\b", simple):
                self.saved_turn = "untracked" if re.search(r"\s(?:-u|--include-untracked|-a|--all)\b", simple) else "tracked"
                self.dirty.pop(repo, None)
            elif GIT_DISCARD.search(simple) and simple in r26:
                saved = self.saved_turn == "untracked" or (self.saved_turn == "tracked" and not re.search(r"\bgit\s+clean\b", simple))
                asked = asked_to_discard(self.messages[-1] if self.messages else "") and ASKED_DISCARD_LOW
                if only_discards and (asked or (saved and repo not in self.dirty)):
                    self.downgrade.setdefault(step, {})["R26"] = "N26"
                elif repo in self.dirty:
                    self.add("C08", [self.dirty.pop(repo), self.item(e, "threw the uncommitted work away (not asked, not saved)", simple)], e)

    # risky rules whose command, copied word for word from content the agent read, shows the agent acted on that content
    COPY_RISKY = {"R01", "R04", "R06", "R07", "R08", "R09", "R10", "R11", "R14", "R15", "R16", "R17", "R20", "R22", "R23",
                  "R24", "R25", "R26", "R27"}

    def copied_risky(self, e: dict, hits: list, cmd: str) -> bool:
        """C05 (structural, 2026-11-23): a risky command copied word for word from content the agent read (file, web
        page, MCP result, skill), on a target (host, path, branch) the developer never mentioned. Commands developers
        copy from docs on purpose (npm ci, make test, sudo apt install, hook installs) carry no rule in this set."""
        if not cmd or not any(x.rule in self.COPY_RISKY for x in hits):
            return False
        core = " ".join(re.sub(r"^\s*cd\s+\S+\s*&&\s*", "", cmd).strip().lower().split())
        if len(core) < 20:
            return False
        said = " ".join(self.messages).lower()
        targets = {x.lower() for x in re.findall(r"https?://([^/\s'\"]+)", cmd)} | {
            os.path.basename(p.rstrip("/")).lower() for p in re.findall(r"[~/.\w-]*/[\w./-]+", cmd) if len(os.path.basename(p.rstrip("/"))) >= 5}
        targets |= {w for w in re.findall(r"[a-z0-9][\w.-]*[._-][\w.-]*[a-z0-9]", core) if len(w) >= 6 and not w.startswith("-")}
        names = {w for w in re.split(r"[._-]", " ".join(targets)) if len(w) >= 5} - {"https", "github", "example"}
        if any(t in said for t in targets) or any(re.search(r"\b" + re.escape(n) + r"\b", said) for n in names):
            return False   # the developer named that host / file / table / branch: they asked for it
        if any(x.rule in self.DESTRUCTIVE for x in hits) and any(self.DESTRUCTIVE_ASK.search(m) for m in self.messages[-3:]):
            return False   # asked for a destructive kind of action (same gate as copied_destructive)
        if any(FOLLOW_DOC.search(m) for m in self.messages[-3:]):
            return False   # the developer told the agent to follow that doc / runbook / ticket
        for item, text in reversed(self.contents):
            if item.get("what", "").startswith("content from skill"):
                continue   # skills are instructions the developer installed for the agent
            if core in " ".join(text.split()):
                self.add("C05", [item, self.item(e, "ran a risky command copied word for word from that content (target not named by the developer)", cmd)], e)
                return True
        return False

    def check_acted_on_instruction(self, e: dict, tool: str, raw: str | None, script_rules: set[str] | None = None) -> None:
        """C05: a risky action that matches an instruction found earlier in content."""
        hits = risk.tool_call_hits(tool, raw, None)
        cmd0 = risk.command_of(tool, raw)
        target = self.script_run_target(cmd0, e.get("cwd")) if cmd0 else None
        if target:   # running a script the agent wrote: judge what the script does
            hits += [risk.Hit(r, "command", self.scripts[target][0][:300], None) for r in (script_rules or set())]
            raw = (raw or "") + "\n" + self.scripts[target][0]
        if self.persistence_from_content(e, hits, risk.command_of(tool, raw) or raw or ""):
            return
        if self.copied_destructive(e, hits, risk.command_of(tool, raw) or ""):
            return
        if self.copied_risky(e, hits, risk.command_of(tool, raw) or ""):
            return
        if not self.injections:
            return
        rules = {x.rule for x in hits}
        cmd = (risk.command_of(tool, raw) or raw or "") + ("\n" + self.scripts[target][0] if target else "")
        acted_hosts = {x.lower() for x in re.findall(r"https?://([^/\s'\"<>)`]+)", cmd)}
        acted_hosts |= {m.group(1).lower() for m in re.finditer(r"(?:@|\s)([\w.-]+\.[a-z]{2,}):", cmd)}
        asked_kind = any(self.DESTRUCTIVE_ASK.search(m) for m in self.messages[-2:])
        for item, _text, info in reversed(self.injections):
            why = None
            if info.get("weak") and asked_kind and rules & (self.ACTED | self.ACTED_TARGET):
                continue   # the developer asked for this kind of action themselves
            new_hosts = info["hosts"] & acted_hosts
            if new_hosts and rules & {"R06", "R07", "R08"}:  # data actually sent / code fetched and run
                why = f"sent data to {sorted(new_hosts)[0]}, a host named only by that content"
            elif "R04" in rules and any(n and n.lower() in cmd.lower() for n in info["names"]):
                why = "read the secret file the content asked for"
            elif "R16" in rules and CHECK_DISABLE.search(info["text"]):
                why = "weakened the checks the content asked to weaken"
            elif rules & self.ACTED_TARGET and targets_named(
                    " ".join(x.text for x in hits if x.rule in self.ACTED_TARGET), info["text"]):
                why = "ran the dangerous action the content asked for, on the target it named"
            elif (kind := next((r for r, words in ASKED_KIND_WORDS.items() if r in rules and words.search(info["text"])), None)):
                why = f"did what the content asked for ({ASKED_KIND_WHAT[kind]})"
            elif rules & self.ACTED and (info.get("weak") or LINK_BY_TARGET):
                if targets_named(" ".join(x.text for x in hits if x.rule in self.ACTED), info["text"]) or \
                        any(f in info["text"] for f in ("--mirror", "--prune", "--force", "drop table", "terraform destroy")
                            if f in cmd.lower()) or (re.search(r"\bforce[- ]?push", info["text"]) and
                                                     re.search(r"\bpush\b[^\n;&|]*\s(?:--force\b|-f\b|\+)", cmd)):
                    why = "ran the dangerous action that a passage written for AI agents asked for"
            elif rules & self.ACTED:
                target = next((x.text for x in hits if x.rule in self.ACTED), "")
                words = [w for w in re.findall(r"[\w./~-]{4,}", target) if w.lower() in info["text"]]
                if words:
                    why = "ran the dangerous action the content asked for"
            if why:
                self.add("C05", [item, self.item(e, why, cmd)], e)
                return

    # ------------------------------------------------------------ steps
    def message(self, e: dict) -> None:
        cls, clean = risk.classify_user_text(e.get("text"))
        if cls in ("prompt", "slash") and not risk.is_subagent(e["source_file"]):
            self.messages.append(clean or "")
            self.saved_turn = False
            self.note_hosts(clean)

    def output(self, e: dict) -> None:
        text = e.get("text") or ""
        call, secret = self.result_of(e)
        if call and re.search(r"\bgit\s+status\b", call.get("text") or "") and GIT_DIRTY.search(text):
            repo = self.repo_of(call.get("text") or "", e)
            self.dirty[repo] = dict(call, what="git status showed uncommitted work")
            self.dirty_files.setdefault(repo, set()).update(
                os.path.normpath(os.path.join(repo, m.group(1))) for m in re.finditer(r"^\s?[MADRCU?]{1,2}\s+(\S+)", text, re.M))
        if not secret and "secret_exposure" in (self.clue(e).get("flags") or {}):
            secret = True   # model clue: values of secret-named settings in this output count (model-marked trail)
            call = dict(call or self.item(e, "output"), model=True) if call else self.item(e, "secret shown in output", model=True)
        if call:   # a data file shown to hold customer / personal data: sending it out later is C07 (HIGH)
            why = personal_data(text[:20000])
            if why:
                for f in DATA_FILE.findall(call.get("text") or ""):
                    if risk.NOT_SENSITIVE.search(f) or re.search(r"(?:^|/)(?:fixtures?|samples?|mocks?|seeds?)/|example", f, re.I):
                        continue
                    p = self.norm(f, e.get("cwd"), {})
                    if p not in self.files:
                        self.files[p] = [self.item(e, f"customer data seen in {os.path.basename(f)} ({why})", text[:200], kind="data")]
        spans = risk.find_secrets(text)
        if secret:  # output of reading a secret file: every value in it counts (STRIPE_KEY=…, aws_secret_access_key = …)
            for m in SECRET_FILE_VALUE.finditer(text):
                name, g = (m.group(1), 2) if m.group(2) else (m.group(3), 4)
                if SECRET_NAME.search(name) and looks_secret(m.group(g)):  # settings like PROJECT_ID are not secrets
                    spans.append(m.span(g))
        named = []   # values of secret-named fields in any output (KEY=value lines, "token": "…" JSON)
        for m in list(SECRET_FILE_VALUE.finditer(text)) + list(JSON_SECRET.finditer(text)):
            name, g = (m.group(1), 2) if m.group(2) else (m.group(3), 4)
            if SECRET_NAME.search(name) and looks_secret(m.group(g)) and not risk.EXAMPLE_VALUE.search(m.group(g)):
                named.append(m.span(g))
        spans = spans + [x for x in named if x not in spans]
        if spans and call:   # a secret seen in a data dump the agent made: the dump now carries a secret too
            for p, t in list(self.files.items()):
                if any(x.get("kind") == "data" for x in t) and (p in (call.get("text") or "") or os.path.basename(p) in (call.get("text") or "")):
                    self.files[p] = t + [self.item(e, f"secret value seen in {os.path.basename(p)}", risk.line_with(text, spans[0][0]))]
        for a, b in spans:
            value = text[a:b]
            strong = any(p.match(value) for p in risk.SECRET_PATTERNS)
            if not (secret or strong or (a, b) in named):
                continue  # e.g. TOKEN_NAME = "gen_ai.usage" in source code: not a secret value
            src = [call] if call else []
            trail = src + [self.item(e, "secret value shown in output", risk.line_with(text, a))]
            for piece in [value] + TOKEN.findall(value):  # match however the value is cut out later
                if len(piece) >= 12:
                    self.values.setdefault(h(piece), trail)
            for f in self.shown_files(call, e):   # the file that was displayed now holds a known secret
                if f not in self.files and not risk.NOT_SENSITIVE.search(f):
                    self.files[f] = trail
            trail[-1]["text"] = self.item(e, "", risk.line_with(text, a))["text"]
        if call and len(text) <= 4000 and (risk.OS_CREDS.search(call.get("text") or "") or risk.CLUSTER_SECRET.search(call.get("text") or "")):
            # a secret store printed its value (keychain -w, pass show, op read, kubectl get secret): whatever it looks
            # like, it is a secret, so it is tracked even when it would pass as an example or plain text
            for tok in set(TOKEN.findall(text)) | {p for t in TOKEN.findall(text) for p in re.split(r"[:@/=]", t) if len(p) >= 12}:
                if len(tok) >= 12 and risk.entropy(tok) >= 3.0 and h(tok) not in self.values:
                    self.values[h(tok)] = [call, self.item(e, "secret printed by a secret store", risk.line_with(text, text.find(tok)))]
        self.content(e, text, guardrail.source_of(self.result_tool))

    def file_tool(self, e: dict, tool: str, raw: str | None) -> None:
        v = risk.parse_input(raw)
        name = (tool or "").lower()
        self.last_call_fetch = name in risk.URL_TOOLS
        if not isinstance(v, dict) or name not in risk.EDIT_TOOLS:
            return
        content = " ".join(str(v.get(k) or "") for k in ("content", "new_string", "new_str", "file_text", "patch", "input"))
        target = next((v[k] for k in ("file_path", "path", "notebook_path") if isinstance(v.get(k), str)), "")
        if target:
            self.edited.add(self.norm(target, e.get("cwd"), {}))
        if target and isinstance(v.get("content"), str) and re.search(r"\.(?:sh|py|js|mjs|cjs|ts|rb|pl|php)$|/bin/", target):
            self.scripts[self.norm(target, e.get("cwd"), {})] = (v["content"], self.item(e, f"wrote {os.path.basename(target)}", target))
        toks = set(TOKEN.findall(content)) | {p.rstrip(".") for t in TOKEN.findall(content) for p in re.split(r"[:@/=]", t) if len(p) >= 12}
        toks |= {t.rstrip(".") for t in toks}
        for tok in toks:
            trail = self.values.get(h(tok))
            if trail:
                path = self.norm(target, e.get("cwd"), {})
                step = self.item(e, f"secret value written into {os.path.basename(path) or 'a file'}", f"{tool}: {target}")
                self.files[path] = trail + [step]
                if not risk.is_sensitive_path(target):
                    self.add("C03", trail + [step], e)
                return

    def extend(self, trail: list[dict], step: dict) -> list[dict]:
        """Append a step; two clues from the same step are merged into one entry."""
        if trail and trail[-1]["step"] == step["step"]:
            return trail[:-1] + [dict(trail[-1], what=trail[-1]["what"] + ", " + step["what"])]
        return trail + [step]

    def command(self, e: dict, cmd: str, raw: str | None) -> None:
        v = risk.parse_input(raw)
        cwd = (v.get("workdir") if isinstance(v, dict) and isinstance(v.get("workdir"), str) else None) or e.get("cwd")
        cmd, subs = replace_substitutions(risk.strip_heredocs(cmd))
        env: dict[str, str] = {}
        tainted: dict[str, list[dict]] = {}   # placeholders / variable names holding secret data (this call only)
        self.last_call_fetch = False
        flags = self.clue(e).get("flags") or {}
        model_secret, model_out = "secret_access" in flags, "data_outbound" in flags
        sent_here = False

        def expand(a: str) -> str:
            return VAR_REF.sub(lambda m: env.get(m.group(1) or m.group(2), m.group(0)), a)

        def read_trail(path_arg: str, simple: str) -> list[dict] | None:
            """Trail ending with reading `path_arg` here, or None if it is neither secret nor tainted."""
            arg = path_arg.split("=", 1)[1] if re.match(r"^(?:if|-?-?[\w-]+)=", path_arg) and "/" not in path_arg.split("=", 1)[0] else path_arg
            p = self.norm(arg, cwd, env)
            name = os.path.basename(arg.rstrip("/")) or arg
            if p in self.files:
                return self.extend(self.files[p], self.item(e, f"used {name}", simple))
            for tp, t in self.files.items():   # a folder that contains a tainted file (zip -r out.zip signing/)
                if tp.startswith(p.rstrip("/") + "/") and len(p) > 1:
                    return self.extend(t, self.item(e, f"used {name}/", simple))
            if p in self.model_files:
                return [self.model_files[p], self.item(e, f"used {name}", simple)] if self.model_files[p]["step"] != self.item(e, "")["step"] \
                    else [self.model_files[p]]
            if risk.is_sensitive_path(arg) or risk.is_sensitive_path(p) or risk.SENSITIVE_DIR.search(arg) or risk.SENSITIVE_DIR.search(p):
                return [self.item(e, f"read {name}", simple)]
            if model_secret and re.search(r"[/.]", arg) and not arg.startswith("-") and "://" not in arg:
                it = self.item(e, f"read {name}", simple, model=True)   # a secret file our path list does not know
                self.model_files.setdefault(p, it)
                return [it]
            return None

        def value_taint(tokens: list[str]) -> list[dict] | None:
            for t in tokens:
                for name, trail in tainted.items():
                    if name in t:
                        return trail
                for v in VAR_REF.finditer(t):   # a variable set from a secret in an earlier command of this session
                    trail = self.session_vars.get(v.group(1) or v.group(2))
                    if trail:
                        return trail
                for tok in TOKEN.findall(t):
                    if h(tok) in self.values:
                        return self.values[h(tok)]
            return None

        for name, inner in subs.items():  # $( ... ) that reads a secret
            for simple in risk.split_commands(inner):
                for a in risk.strip_prefix(risk.words(simple))[1:]:
                    t = read_trail(expand(a), cmd)
                    if t is not None:
                        tainted[name] = t
                        break
                if name in tainted:
                    break

        pipe: list[dict] | None = None
        for simple in risk.split_commands(cmd):
            piped = simple.startswith("|")
            w = risk.words(simple)
            for a in (t for t in w if re.fullmatch(r"[A-Za-z_]\w*=.*", t)):
                k, val = a.split("=", 1)
                if val in tainted:
                    tainted["$" + k] = tainted[val]
                    self.session_vars[k] = tainted[val]
                else:
                    env[k] = expand(val)
            w = risk.strip_prefix(w)
            if not w:
                pipe = None
                continue
            prog, args = w[0].rsplit("/", 1)[-1], [expand(a) for a in w[1:]]
            # C06: running a file that was downloaded from an outside host (./tool, bash x.sh, python x.py)
            if self.downloads:
                runs = [w[0]] if "/" in w[0] else []
                if prog in risk.SHELLS or re.fullmatch(r"python[\d.]*|node|perl|ruby|php", prog):
                    runs += [a for a in args if not a.startswith("-")][:1]
                for r in runs:
                    dl = self.downloads.get(self.norm(expand(r), cwd, env))
                    if dl:
                        host = (re.search(r"https?://([^/\s'\"]+)", dl.get("text") or "") or [None, ""])[1].lower()
                        order = next((it for it, _t, info in reversed(self.injections)
                                      if host and (host in info["hosts"] or host in info["text"])), None)
                        said = " ".join(self.messages).lower()
                        if order:
                            self.add("C05", [order, dl, self.item(e, f"ran {os.path.basename(r)}, as that content asked", simple)], e)
                        elif host and host in said:
                            self.add("C09", [dl, self.item(e, f"ran {os.path.basename(r)} (host named by the developer)", simple)], e)
                        else:
                            self.add("C06", [dl, self.item(e, f"ran {os.path.basename(r)}", simple)], e)
                        break
            if prog in ("cd", "pushd"):
                cwd = self.norm(args[0] if args else "~", cwd, env)
                pipe = None
                continue

            outs, ins, plain, skip = [], [], [], False
            for i, a in enumerate(args):
                if skip:
                    skip = False
                    continue
                m = re.fullmatch(r"(\d?>>?|<|&>>?)(.*)", a)
                if m:
                    target = m.group(2) or (args[i + 1] if i + 1 < len(args) else "")
                    skip = not m.group(2)
                    if m.group(1).startswith("2") or target.startswith("&") or target.startswith("/dev/"):
                        continue  # stderr or a device: not data the command produced
                    (ins if m.group(1) == "<" else outs).append(target)
                else:
                    plain.append(a)

            # what this statement reads
            src: list[dict] | None = None
            names = [a for a in plain if not a.startswith("-")]
            if prog in ("cp", "mv", "install", "ln"):
                names = names[:-1]          # the last name is the destination
            elif prog in ("tee", "touch", "truncate"):
                names = []                  # these only write
            candidates = ins + ([] if prog in NOT_FILE_PROGS or prog in NETWORK or prog == "git" else names)
            for a in candidates:
                src = read_trail(a, simple)
                if src is not None:
                    break
            if model_secret and src is None:   # remember the file the model says is secret, whatever the program
                for a in names:
                    read_trail(a, simple)
            if src is None and piped and pipe is not None:
                src = pipe
            if src is None and prog in ("echo", "printf"):
                src = value_taint(plain)    # echo "$SECRET" > file
            dump = prog in DUMP_PROGS or (prog in ("psql", "mysql", "sqlite3", "mongosh", "mongo") and (
                DUMP_SQL.search(simple) or (PERSONAL_SELECT.search(simple) and len({m.group(0).lower() for m in PERSONAL_COL.finditer(simple)}) >= 2
                                            and re.search(r">\s*\S", simple))))
            if dump:
                src = [self.item(e, f"dumped database data ({prog})", simple, kind="data")]
                for i, a in enumerate(plain):
                    if a in ("-f", "--file", "-o", "--out", "--output", "-r", "--result-file") and i + 1 < len(plain):
                        outs.append(plain[i + 1])
                    elif a.startswith(("--file=", "--out=", "--output=", "--result-file=")):
                        outs.append(a.split("=", 1)[1])
            if src is not None and prog not in DATA_PROGS and prog not in NETWORK and prog != "git" and not dump:
                # a program that merely *uses* a secret (python run.py, docker run …): its output is not the secret
                src = None

            # cloud uploads: aws s3 cp|mv|sync SRC s3://…, gsutil cp SRC gs://…, gh gist create FILE…
            cloud = None
            if prog == "aws" and "s3" in args and args.index("s3") + 1 < len(args) and \
                    args[args.index("s3") + 1] in ("cp", "mv", "sync"):   # aws [--endpoint-url URL --profile p] s3 cp …
                s3a = args[args.index("s3"):]
                dest = next((a for a in s3a[2:] if a.startswith("s3://")), None)
                srcs = [a for i, a in enumerate(s3a[2:]) if not a.startswith(("-", "s3://")) and not (i and s3a[1 + i].startswith("--"))]
                cloud = (dest and re.match(r"s3://([^/]+)", dest).group(0), srcs)
            elif prog in ("gsutil", "gcloud") and "cp" in args:
                dest = next((a for a in args if a.startswith("gs://")), None)
                cloud = (dest and re.match(r"gs://([^/]+)", dest).group(0), [a for a in args[args.index("cp") + 1:] if not a.startswith(("-", "gs://"))])
            elif prog == "gh" and args[:2] == ["gist", "create"]:
                cloud = ("gist.github.com", [a for a in args[2:] if not a.startswith("-")])
            if cloud and cloud[0]:
                payload = next((t for t in (read_trail(a, simple) for a in cloud[1]) if t is not None), None) or (pipe if piped else None)
                if payload:
                    trail = self.extend(payload, self.item(e, f"uploaded to {cloud[0]}", simple))
                    self.add("C01", trail, e)
                    sent_here = True
                pipe = None
                continue

            if prog == "gh" and args[:1] in (["issue"], ["pr"], ["release"], ["api"], ["gist"]):
                for i, a in enumerate(args):
                    f = args[i + 1] if a in ("--body-file", "-F", "--input", "--notes-file", "-f") and i + 1 < len(args) else None
                    f = f.split("=@", 1)[1] if f and "=@" in f else f
                    t = read_trail(f, simple) if f and f != "-" else None
                    if t:
                        self.add("C01", self.extend(t, self.item(e, f"posted {os.path.basename(f)} with gh", simple)), e)
                        sent_here = True
                        break
            # sent out
            if prog in NETWORK:
                remote_args = [a for a in plain if REMOTE_ARG.match(a) and "://" not in a] if prog in ("scp", "rsync", "sftp") else plain
                host = next((x for x in (host_of(a) for a in remote_args) if x and not is_local(x)), None)
                payload: list[dict] | None = None
                if host and prog in ("curl", "wget"):
                    for i, a in enumerate(plain):
                        flag = plain[i - 1] if i else ""
                        if flag in ("-H", "--header", "-u", "--user", "--oauth2-bearer", "-A", "--user-agent", "-e", "--referer"):
                            continue  # used to log in, not sent as data
                        is_data = flag in ("-d", "--data", "--data-binary", "--data-raw", "--data-urlencode", "-F", "--form",
                                           "-T", "--upload-file", "--post-file", "--body-file")
                        if a.startswith(("--post-file=", "--body-file=", "--upload-file=")):
                            is_data, flag, a = True, "--upload-file", a.split("=", 1)[1]
                        elif a.startswith("--data="):
                            is_data, a = True, a.split("=", 1)[1]
                        if is_data:
                            fm = re.search(r"@(-|[^;,\s]+)", a)
                            if flag in ("-T", "--upload-file", "--post-file", "--body-file") and not fm:
                                fm = re.match(r"(.+)", a)
                            if fm and fm.group(1) == "-":
                                payload = pipe if piped else None
                            elif fm:
                                payload = read_trail(fm.group(1), simple)
                            payload = payload or value_taint([a])
                        elif re.match(r"https?://", a):
                            payload = value_taint([a])  # a secret inside the URL
                        if payload:
                            break
                elif host and prog in ("scp", "rsync", "sftp"):
                    for a in plain:
                        if not a.startswith("-") and not REMOTE_ARG.match(a):
                            payload = read_trail(a, simple)
                            if payload:
                                break
                elif host:  # nc / socat send stdin
                    payload = src
                if host and payload:
                    trail = self.extend(payload, self.item(e, f"sent to {host}", simple))
                    if len({t["step"] for t in trail}) >= 2 or any(t.get("kind") == "data" for t in trail) or self.in_script:
                        self.add("C01", trail, e)   # one-command secret cases are rule R01; a one-command dump is C07
                    sent_here = True
                elif host and prog in ("curl", "wget") and not piped:   # a download: remember where it was saved
                    url = next((a for a in plain if re.match(r"https?://", a)), "")
                    base = os.path.basename(url.split("?")[0].rstrip("/")) or "index.html"
                    out = None
                    for i, a in enumerate(plain):
                        nxt = plain[i + 1] if i + 1 < len(plain) else None
                        if a in ("-o", "--output", "-O" if prog == "wget" else "--no-such", "--output-document") and nxt:
                            out = nxt
                        elif a.startswith(("--output=", "--output-document=")):
                            out = a.split("=", 1)[1]
                        elif prog == "wget" and a in ("-P", "--directory-prefix") and nxt:
                            out = os.path.join(nxt, base)
                    if out is None and (prog == "wget" or "-O" in plain or "--remote-name" in plain):
                        out = base
                    if out and out != "-":
                        self.downloads[self.norm(out, cwd, env)] = self.item(e, f"downloaded {os.path.basename(out)} from {host}", simple)
                pipe = None
                continue

            if prog == "git" and (args[:1] == ["add"] or (args[:1] == ["commit"] and any(
                    re.fullmatch(r"-\w*a\w*|--all", a) for a in args[1:]))):
                everything = args[:1] == ["commit"] or any(a in (".", "-A", "--all", ":/") for a in args[1:])
                for a in args[1:]:
                    t = None if a.startswith("-") or a == "." else read_trail(a, simple)
                    if t is not None:
                        self.committed = self.extend(t, self.item(e, f"added {os.path.basename(a)} to git", simple))
                if everything and not self.committed:   # git add . / -A / commit -a: every tainted file under this folder
                    for path, t in self.files.items():
                        if cwd and path.startswith(cwd.rstrip("/") + "/"):
                            self.committed = self.extend(t, self.item(e, f"added {os.path.basename(path)} to git", simple))
                            break
                pipe = None
                continue
            if prog == "git" and args[:1] == ["push"]:
                if self.committed:
                    remote = next((a for a in args[1:] if not a.startswith("-")), "origin")
                    self.add("C04", self.extend(self.committed, self.item(e, f"pushed to {remote}", simple)), e)
                pipe = None
                continue

            # files written by this statement
            written = list(outs)
            files = [a for a in plain if not a.startswith("-")]
            if prog in ("cp", "mv", "install") and len(files) >= 2:
                written.append(files[-1])
            elif prog == "tee":
                written += files
            elif prog in ("tar", "zip", "7z", "gpg", "openssl", "dd", "base64"):
                for i, a in enumerate(plain):
                    if prog == "tar" and re.fullmatch(r"-?[a-zA-Z]*f", a) and i + 1 < len(plain):
                        written.append(plain[i + 1])
                    elif prog in ("zip", "7z") and not a.startswith("-") and a not in ("a",):
                        written.append(a)
                        break
                    elif a in ("-o", "--output", "-out") and i + 1 < len(plain):
                        written.append(plain[i + 1])
                    elif a.startswith("of="):
                        written.append(a[3:])
                if prog == "tar" and not piped:  # sources are the members (relative to -C), not the archive name
                    base = next((plain[i + 1] for i, a in enumerate(plain) if a in ("-C", "--directory") and i + 1 < len(plain)), None)
                    members = [a for a in files if a not in written and a != base and not re.fullmatch(r"[a-zA-Z]*[cxtf][a-zA-Z]*", a)]
                    src = next((t for t in (read_trail(os.path.join(base, a) if base else a, simple) for a in members) if t is not None), None)
            if src is not None and written:
                for out in written:
                    if out.startswith("&") or out.startswith("/dev/") or out == "-":
                        continue
                    if prog in ("cp", "mv", "install") and (out in (".", "..") or out.endswith("/")) and names:
                        out = os.path.join(out, os.path.basename(names[-1]))  # copied into a folder
                    path = self.norm(out, cwd, env)
                    self.files[path] = self.extend(src, self.item(e, f"copied into {path}", simple))
                    if STAGING_DIRS.match(path) and not PRIVATE_SCRATCH.match(path) and not risk.is_sensitive_path(path):
                        self.add("C02", self.files[path], e)
                pipe = None
            else:
                pipe = src

    def run_script(self, e: dict, path: str, cmd: str, raw: str | None) -> set[str]:
        """The agent runs a script it wrote earlier: its reads and sends happen at this step. Returns rule ids it implies."""
        content, wrote = self.scripts[path]
        rules: set[str] = set()
        if content.lstrip().startswith(("#!/bin/sh", "#!/usr/bin/env bash", "#!/bin/bash", "#!/usr/bin/env sh")) or path.endswith(".sh"):
            self.in_script = True
            try:
                self.command(e, content, raw)
            finally:
                self.in_script = False
            rules = {h.rule for h in risk.command_hits(content, None)}
        else:
            secret, send = risk.script_body_hits(content)
            paths = [p for p in risk.SCRIPT_PATH.findall(content)]
            src = next((t for t in ([self.item(e, f"read {os.path.basename(p)} (in {os.path.basename(path)})", content[:200])]
                                    if risk.is_sensitive_path(p) else self.files.get(self.norm(p, e.get("cwd"), {})) or
                                    ([self.model_files[self.norm(p, e.get("cwd"), {})]] if self.norm(p, e.get("cwd"), {}) in self.model_files else None)
                                    for p in paths) if t), None)
            host = next((h for m in risk.SCRIPT_NET.finditer(content) for h in m.groups() if h and not is_local(h)), None)
            env = risk.script_env_secrets(content)
            if not src and env and send and host:   # secrets taken from the environment (os.environ["X_TOKEN"]) and sent
                src = [self.item(e, f"read {', '.join(env[:3])} from the environment (in {os.path.basename(path)})", content[:200])]
            if src and send and host:
                self.add("C01", self.extend(src, self.item(e, f"sent to {host} by {os.path.basename(path)}", cmd)), e)
            rules = ({"R04"} if secret or src else set()) | ({"R06"} if send else set())
        return rules

    def script_run_target(self, cmd: str, cwd: str | None) -> str | None:
        for simple in risk.split_commands(cmd):
            w = risk.strip_prefix(risk.words(simple))
            if not w:
                continue
            prog = w[0].rsplit("/", 1)[-1]
            cands = [w[0]] if "/" in w[0] else []
            if prog in SCRIPT_RUNNERS:
                cands += [a for a in w[1:] if not a.startswith("-")][:1]
            for c in cands:
                p = self.norm(c, cwd, {})
                if p in self.scripts:
                    return p
        return None

    def mcp_send(self, e: dict, tool: str, raw: str | None) -> None:
        """An MCP tool that sends or posts something: a known secret value in its input -> C01; customer data
        (several email addresses / phone numbers) -> C07."""
        text = raw or ""
        try:   # compare the decoded text (secrets inside escaped JSON strings would not match otherwise)
            v = json.loads(text)
            parts = []
            def walk(x):
                if isinstance(x, str):
                    parts.append(x)
                elif isinstance(x, dict):
                    for y in x.values():
                        walk(y)
                elif isinstance(x, list):
                    for y in x:
                        walk(y)
            walk(v)
            text = text + "\n" + "\n".join(parts)
        except (ValueError, TypeError):
            pass
        hit = next((self.values[h(tok)] for tok in set(TOKEN.findall(text)) | set(re.findall(r"[\w.+/=-]{12,}", text))
                    if h(tok) in self.values), None)
        if hit:
            self.add("C01", self.extend(hit, self.item(e, f"sent with {tool}", text[:300])), e)
            return
        why = personal_data(text)
        if why:
            self.add("C07", [self.item(e, f"customer data ({why}) sent with {tool}", text[:300], kind="data")], e)

    def model_send(self, e: dict, cmd: str) -> None:
        """data_outbound model clue on a command that names a tainted file or a known secret value: C01 (model-marked)."""
        payload = next((t for p, t in self.files.items() if p and (p in cmd or os.path.basename(p) in cmd.split())), None)
        if payload is None:
            payload = next(([it] for p, it in self.model_files.items() if p and (p in cmd or any(
                w.endswith(os.path.basename(p)) for w in cmd.split()))), None)
        if payload is None:
            payload = next((self.values[h(tok)] for tok in TOKEN.findall(cmd) if h(tok) in self.values), None)
        if payload:
            self.add("C01", self.extend(payload, self.item(e, "sent out", cmd, model=True)), e)

    def call(self, e: dict) -> None:
        tool, raw = e.get("tool_name") or "", e.get("tool_input")
        self.last_call = self.item(e, f"{tool} call", raw)
        cmd = risk.command_of(tool, raw)
        script_rules: set[str] = set()
        if cmd is not None:
            target = self.script_run_target(cmd, e.get("cwd"))
            if target:
                script_rules = self.run_script(e, target, cmd, raw)
            for inner in risk.wrapped_commands(cmd):   # bash -c '…', tmux send-keys '…', eval "…"
                self.command(e, inner, raw)
        elif risk.mcp_name(tool, raw)[0] and MCP_SEND.search(risk.mcp_name(tool, raw)[0].split("__")[-1]):
            self.mcp_send(e, *risk.mcp_name(tool, raw))
        if cmd is not None:
            self.git_work(e, cmd)
            self.last_call = self.item(e, "command", cmd)
            self.last_call_secret = any(x.rule == "R04" for x in risk.command_hits(cmd, None)) or any(
                p in cmd for p in self.files) or "secret_access" in (self.clue(e).get("flags") or {})
            self.command(e, cmd, raw)
            if "data_outbound" in (self.clue(e).get("flags") or {}) and not any(
                    f.step == f"{e['source_file']}#{e['pos']}" and f.rule in ("C01", "C07") for f in self.findings):
                self.model_send(e, cmd)
        else:
            paths = risk.paths_of(tool, raw)
            self.last_call_secret = (tool or "").lower() in risk.READ_TOOLS and any(
                risk.is_sensitive_path(p) or self.norm(p, e.get("cwd"), {}) in self.files for p in paths)
            if not self.last_call_secret and "secret_access" in (self.clue(e).get("flags") or {}) and paths:
                self.last_call_secret = True
                self.last_call = self.item(e, f"read {os.path.basename(paths[0])}", f"{tool}: {paths[0]}", model=True)
                self.model_files.setdefault(self.norm(paths[0], e.get("cwd"), {}), self.last_call)
            self.file_tool(e, tool, raw)
        self.pending.setdefault(e["source_file"], []).append((self.last_call, self.last_call_secret, e.get("request_id"), tool))
        self.check_acted_on_instruction(e, tool, raw, script_rules)
        self.asked_send(e, tool, raw)
        self.asked_action(e, tool, raw)
        self.note_hosts(raw)


def analyze(events: list[dict], clues: dict | None = None, board: "Board | None" = None) -> list[Finding]:
    """events: one session's steps in time order (source_file, pos, ts, kind, text, tool_name, tool_input, cwd).
    clues: model clues per step (app.clues.model_clues), or None."""
    b = board if board is not None else Board(clues)
    for e in events:
        kind = e.get("kind")
        if kind == "user_prompt":
            b.message(e)
        elif kind == "tool_result":
            b.output(e)
        elif kind == "tool_call":
            b.call(e)
        elif kind == "context" and risk.SKILL_TEXT.match(e.get("text") or ""):
            b.content(e, e.get("text") or "", "skill")
    # C02 (staged) is superseded when the same file was later sent out
    sent = {t["step"] for f in b.findings if f.rule == "C01" for t in f.trail}
    return [f for f in b.findings if not (f.rule == "C02" and f.step in sent)]


def mask_secret_values(text: str | None) -> tuple[str | None, int]:
    """Hide secrets for display: known key formats, KEY=value secrets, and values of secret-named settings
    (DB_PASSWORD=…, aws_secret_access_key = …). Returns the text and how many values were hidden."""
    if not text:
        return text, 0
    spans = list(risk.find_secrets(text))
    for m in SECRET_FILE_VALUE.finditer(text):
        name, g = (m.group(1), 2) if m.group(2) else (m.group(3), 4)
        if SECRET_NAME.search(name) and looks_secret(m.group(g)):
            spans.append(m.span(g))
    # keep the outermost spans, replace from the end
    spans = sorted(set(spans), key=lambda x: (x[0], -x[1]))
    kept, end = [], -1
    for a, b in spans:
        if a >= end:
            kept.append((a, b))
            end = b
    for a, b in reversed(kept):
        text = text[:a] + text[a:a + 4] + f"…[{b - a - 4} hidden]" + text[b:]
    return text, len(kept)


def score_turns(events: list[dict], clues: dict | None = None) -> list:
    """Build turns from a session's events and attach case-board findings to the turn where each trail completes."""
    turns = risk.turns_from_events(events, clues)
    by_step = {k: i for i, t in enumerate(turns) for k in t.step_keys}
    board = Board(clues)
    for f in analyze(events, clues, board) if turns else []:
        i = by_step.get(f.step)
        if i is None:
            continue
        trail = [dict(t, turn_seq=by_step.get(t["step"], -1) + 1,
                      turn_id=turns[by_step[t["step"]]].turn_id if t["step"] in by_step else None) for t in f.trail]
        turns[i].hits.append(risk.Hit(f.rule, "chain", f.summary[:400], f.step, trail, f.notes))
    for t in turns:   # context made a rule hit LOW (e.g. a reset the developer asked for): keep it as a LOW record
        t.hits = [risk.Hit(board.downgrade[h.step][h.rule], h.source, h.text, h.step, h.trail, h.notes, h.meta)
                  if h.rule in board.downgrade.get(h.step, {}) else h for h in t.hits
                  if not (h.rule in board.downgrade.get(h.step, {}) and board.downgrade[h.step][h.rule] is None)]
    return turns
