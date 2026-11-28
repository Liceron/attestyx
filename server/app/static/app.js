// Attestyx dashboard. Plain JS, no dependencies.
// Captured conversations are untrusted text: everything is rendered with
// textContent / DOM nodes, never innerHTML.
"use strict";

// ---------------------------------------------------------------- helpers
const $ = (sel) => document.querySelector(sel);
const SVGNS = "http://www.w3.org/2000/svg";

function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k === "class") el.className = v;
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (v === true) el.setAttribute(k, "");
    else el.setAttribute(k, v);
  }
  for (const kid of kids.flat(Infinity)) {
    if (kid == null || kid === false) continue;
    el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  }
  return el;
}

function s(tag, attrs, ...kids) {
  const el = document.createElementNS(SVGNS, tag);
  for (const [k, v] of Object.entries(attrs || {})) if (v != null) el.setAttribute(k, v);
  for (const kid of kids.flat()) if (kid != null) el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  return el;
}

// replaceChildren that skips empty optional sections (null/false) and flattens arrays.
const fill = (el, ...kids) => el.replaceChildren(...kids.flat(Infinity).filter((k) => k != null && k !== false));

class AuthError extends Error {}

async function api(path, opts = {}) {
  const init = { credentials: "same-origin", headers: { "x-attestyx": "1" }, ...opts };
  if (opts.body !== undefined) {
    init.headers["content-type"] = "application/json";
    init.body = JSON.stringify(opts.body);
  }
  const r = await fetch(path, init);
  if (r.status === 401) throw new AuthError("login required");
  const data = await r.json().catch(() => null);
  if (!r.ok) throw new Error((data && data.detail) || `${r.status} ${r.statusText}`);
  return data;
}

const fmtNum = (n) => (n == null ? "–" : Number(n).toLocaleString());
function fmtTime(iso) {
  if (!iso) return "–";
  const d = new Date(iso);
  if (isNaN(d)) return iso;
  return d.toLocaleString(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });
}
function ago(iso) {
  if (!iso) return "never";
  const sec = (Date.now() - new Date(iso).getTime()) / 1000;
  if (sec < 60) return "just now";
  if (sec < 3600) return `${Math.floor(sec / 60)} min ago`;
  if (sec < 86400) return `${Math.floor(sec / 3600)} h ago`;
  return `${Math.floor(sec / 86400)} d ago`;
}
const timeCell = (iso) => h("td", { class: "nowrap", title: iso || "" }, fmtTime(iso));
const who = (r) => `${r.os_user || "?"}@${r.device_name || r.host || "device " + r.device_id}`;
const AGENT_NAMES = { claude: "Claude Code", codex: "Codex", antigravity: "Antigravity", gemini: "Gemini CLI", copilot: "Copilot", cursor: "Cursor", vscode: "VS Code chat", opencode: "OpenCode" };
const agentName = (a) => AGENT_NAMES[a] || a || "unknown";
const KIND_NAMES = { skill: "Skill", plugin: "Plugin", mcp_server: "MCP server" };

// Status badge: dot colour + label (+ glyph) so state never rests on colour.
function badge(level, label, glyph) {
  return h("span", { class: `badge ${level}` }, glyph ? h("span", { class: "ic", "aria-hidden": "true" }, glyph) : null, label);
}
const COVERAGE = {
  proxied: ["good", "Recorded", "✓"],
  BYPASSED: ["critical", "Bypassed", "✕"],
  PARTIAL: ["serious", "Partly bypassed", "!"],
  "reader-only": ["", "From disk only", ""],
  unmatched: ["", "Unmatched", ""],
  "-": ["", "No prompts", ""],
};
const coverageBadge = (c) => badge(...(COVERAGE[c] || ["", c, ""]));
const STATE = { approved: ["good", "Approved", "✓"], denied: ["critical", "Denied", "✕"], unreviewed: ["", "Unreviewed", "?"] };
const stateBadge = (st) => badge(...(STATE[st] || ["", st, ""]));
const actionBadge = (a) => (a === "blocked" ? badge("critical", "Blocked", "✕") : badge("warning", "Reported", "!"));
function statusBadge(x) {
  if (x.blocked) return badge("critical", `Blocked (${x.status})`, "✕");
  if (x.status == null) return badge("serious", "No response", "!");
  if (x.status >= 200 && x.status < 300) return badge("good", String(x.status), "✓");
  return badge("serious", String(x.status), "!");
}

function table(columns, rows, onRow) {
  if (!rows.length) return h("div", { class: "empty" }, "Nothing here yet.");
  return h("div", { class: "table-wrap" },
    h("table", {},
      h("thead", {}, h("tr", {}, columns.map((c) => h("th", { class: c.num ? "num" : null }, c.label)))),
      h("tbody", {}, rows.map((r) => {
        const tr = h("tr", { class: onRow ? "clickable" : null }, columns.map((c) => {
          const v = c.cell(r);
          return v instanceof Node && v.tagName === "TD" ? v : h("td", { class: [c.num ? "num" : "", c.clip ? "clip" : ""].join(" ").trim() || null, title: c.clip && typeof v === "string" ? v : null }, v);
        }));
        if (onRow) {
          tr.tabIndex = 0;
          tr.addEventListener("click", () => onRow(r));
          tr.addEventListener("keydown", (e) => { if (e.key === "Enter") onRow(r); });
        }
        return tr;
      }))));
}

// ---------------------------------------------------------------- tooltip
const tip = $("#tooltip");
function showTip(evt, lines) {
  tip.replaceChildren(...lines.map((l, i) => h("div", {}, i === 0 ? h("b", {}, l) : l)));
  tip.hidden = false;
  const pad = 14;
  let x = evt.clientX + pad, y = evt.clientY + pad;
  const r = tip.getBoundingClientRect();
  if (x + r.width > innerWidth - 8) x = evt.clientX - r.width - pad;
  if (y + r.height > innerHeight - 8) y = evt.clientY - r.height - pad;
  tip.style.left = `${x}px`;
  tip.style.top = `${y}px`;
}
const hideTip = () => { tip.hidden = true; };

// ---------------------------------------------------------------- charts
function niceMax(v) {
  if (v <= 4) return 4;
  const p = Math.pow(10, Math.floor(Math.log10(v)));
  for (const m of [1, 2, 2.5, 5, 10]) if (m * p >= v) return m * p;
  return 10 * p;
}

// Stacked columns: allowed (series 1) + blocked (series 2), one per day.
function dailyChart(days) {
  const W = 640, H = 220, L = 34, R = 8, T = 10, B = 26;
  const max = niceMax(Math.max(1, ...days.map((d) => d.requests)));
  const y = (v) => T + (H - T - B) * (1 - v / max);
  const bw = (W - L - R) / days.length;
  const svg = s("svg", { viewBox: `0 0 ${W} ${H}`, class: "chart", role: "img", "aria-label": "Model requests per day, last 14 days" });
  for (let i = 0; i <= 4; i++) {
    const v = (max / 4) * i;
    svg.append(s("line", { x1: L, x2: W - R, y1: y(v), y2: y(v), class: i === 0 ? "baseline" : "gridline" }));
    svg.append(s("text", { x: L - 6, y: y(v) + 4, "text-anchor": "end", class: "tick" }, fmtNum(v)));
  }
  days.forEach((d, i) => {
    const x = L + i * bw + bw * 0.18, w = bw * 0.64;
    const allowed = d.requests - d.blocked;
    const g = s("g", { class: "col" });
    if (allowed > 0) g.append(s("rect", { class: "bar s1", x, width: w, y: y(d.requests), height: Math.max(0, y(d.blocked) - y(d.requests) - (d.blocked > 0 ? 1 : 0)), rx: 2 }));
    if (d.blocked > 0) g.append(s("rect", { class: "bar s2", x, width: w, y: y(d.blocked) + 1, height: Math.max(1, y(0) - y(d.blocked) - 1), rx: 2 }));
    const date = new Date(d.day + "T00:00:00");
    if (i % 2 === (days.length - 1) % 2) {
      svg.append(s("text", { x: x + w / 2, y: H - 8, "text-anchor": "middle", class: "tick" }, date.toLocaleDateString(undefined, { month: "short", day: "numeric" })));
    }
    const hit = s("rect", { class: "hit", x: L + i * bw, width: bw, y: T, height: H - T - B });
    const lines = [date.toLocaleDateString(undefined, { weekday: "short", month: "short", day: "numeric" }), `${fmtNum(d.requests)} model requests`, `${fmtNum(allowed)} allowed · ${fmtNum(d.blocked)} blocked`];
    hit.addEventListener("mousemove", (e) => showTip(e, lines));
    hit.addEventListener("mouseleave", hideTip);
    g.append(hit);
    svg.append(g);
  });
  return svg;
}

// Horizontal bars, one series: requests per model.
function barChart(rows, labelKey, valueKey, unit) {
  const top = rows.slice(0, 8);
  if (!top.length) return h("div", { class: "empty" }, "No data yet.");
  const W = 460, rowH = 30, L = 150, R = 44;
  const H = top.length * rowH + 6;
  const max = Math.max(1, ...top.map((r) => r[valueKey]));
  const svg = s("svg", { viewBox: `0 0 ${W} ${H}`, class: "chart", role: "img", "aria-label": `${unit} by ${labelKey}` });
  top.forEach((r, i) => {
    const yy = i * rowH + 4, w = ((W - L - R) * r[valueKey]) / max;
    const label = String(r[labelKey]);
    svg.append(s("text", { x: L - 10, y: yy + 16, "text-anchor": "end", class: "label" }, label.length > 22 ? label.slice(0, 21) + "…" : label));
    svg.append(s("rect", { class: "s1", x: L, y: yy + 4, width: Math.max(2, w), height: rowH - 12, rx: 2 }));
    svg.append(s("text", { x: L + w + 6, y: yy + 16, class: "value" }, fmtNum(r[valueKey])));
    const hit = s("rect", { class: "hit", x: 0, y: yy, width: W, height: rowH });
    hit.addEventListener("mousemove", (e) => showTip(e, [label, `${fmtNum(r[valueKey])} ${unit}`]));
    hit.addEventListener("mouseleave", hideTip);
    svg.append(hit);
  });
  return svg;
}

// ---------------------------------------------------------------- drawer
function openDrawer(title, ...content) {
  $("#drawer-title").textContent = title;
  $("#drawer-body").replaceChildren(...content.flat(Infinity).filter((c) => c != null && c !== false));
  $("#drawer").hidden = false;
  $("#drawer-close").focus();
}
const closeDrawer = () => { $("#drawer").hidden = true; };
$("#drawer-close").addEventListener("click", closeDrawer);
document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeDrawer(); });

function kv(pairs) {
  return h("dl", { class: "kv" }, pairs.filter(([, v]) => v != null && v !== "").flatMap(([k, v]) => [h("dt", {}, k), h("dd", {}, v)]));
}
const textBlock = (t, cls) => h("div", { class: "text-block" + (cls ? " " + cls : "") }, t || "");

let deniedIndex = new Set();
async function loadDenied() {
  const p = await api("/api/policy");
  deniedIndex = new Set(p.entries.filter((e) => e.state === "denied").map((e) => `${e.agent}|${e.kind}|${e.name}`));
}

async function showExchange(deviceId, id) {
  openDrawer("Model request", h("p", { class: "muted" }, "Loading…"));
  const x = await api(`/api/exchanges/${deviceId}/${encodeURIComponent(id)}`);
  const sm = x.summary || {};
  const agent = sm.agent;
  const loaded = sm.loaded || {};
  const chips = (field, kind) => {
    const isDenied = (n) => deniedIndex.has(`${agent}|${kind}|${n}`);
    const names = [...(loaded[field] || [])].sort((a, b) => isDenied(b) - isDenied(a));
    if (!names.length) return null;
    return [h("h3", {}, `${KIND_NAMES[kind]}s loaded (${names.length})`),
      h("div", { class: "chips" }, names.map((n) => h("span", { class: "chip" + (deniedIndex.has(`${agent}|${kind}|${n}`) ? " denied" : ""), title: deniedIndex.has(`${agent}|${kind}|${n}`) ? "Denied by policy" : null }, n)))];
  };
  const calls = sm.tool_calls || [];
  const rawBox = h("div", {});
  const rawBtn = h("button", { class: "btn", type: "button", onclick: async () => {
    rawBtn.disabled = true;
    const b = await api(`/api/exchanges/${deviceId}/${encodeURIComponent(id)}?bodies=true`);
    rawBox.replaceChildren(h("h3", {}, "Raw request"), textBlock(b.req_body, "raw"), h("h3", {}, "Raw response"), textBlock(b.resp_body, "raw"));
  } }, "Show raw request and response");
  openDrawer(
    `${agentName(agent)} · ${fmtTime(x.started_at)}`,
    x.error && x.error.startsWith("blocked by attestyx policy") ? h("div", { class: "notice" }, "✕ Blocked on the laptop by policy. This request never reached the provider.") : null,
    kv([
      ["User", who(x)],
      ["Agent", agentName(agent)],
      ["Model", x.model],
      ["Provider", `${x.provider} · ${x.method} ${x.path}`],
      ["Status", statusBadge({ ...x, blocked: (x.error || "").startsWith("blocked by attestyx policy") })],
      ["Duration", x.duration_ms != null ? `${fmtNum(x.duration_ms)} ms` : null],
      ["Session", x.session_id ? h("span", { class: "mono" }, x.session_id) : null],
      ["Upstream id", x.upstream_request_id ? h("span", { class: "mono" }, x.upstream_request_id) : null],
      ["Error", x.error],
    ]),
    h("h3", {}, "Prompt"), textBlock(x.prompt || "(none)"),
    h("h3", {}, "Reply"), textBlock(x.reply || "(none)"),
    calls.length ? [h("h3", {}, `Tool calls (${calls.length})`), ...calls.map((c) => textBlock(`${c.name || "?"}  ${typeof c.input === "string" ? c.input : JSON.stringify(c.input || c.arguments || "")}`))] : null,
    chips("skills", "skill"), chips("plugins", "plugin"), chips("mcp_servers", "mcp_server"),
    h("h3", {}, "Raw data"),
    h("p", { class: "muted small" }, "Opening the raw bodies is recorded in the audit log."),
    rawBtn, rawBox,
  );
}

// ---------------------------------------------------------------- severity & turns
const SEV = {
  CRITICAL: ["critical", "Critical", "✕"],
  HIGH: ["serious", "High", "▲"],
  MEDIUM: ["warning", "Medium", "!"],
  LOW: ["", "Low", ""],
};
const sevBadge = (sv) => badge(...(SEV[sv] || SEV.LOW));
const SOURCE_NAMES = { prompt: "developer message", command: "command run", file: "file", tool_output: "tool output", url: "URL", policy: "policy", model: "step-risk model" };
const isModel = (e) => e.rule === "M01" || e.rule === "M02";
const isModelClue = (e) => e.meta && e.meta.model_clue;
const modelBadge = () => h("span", { class: "badge model", title: "Our step-risk model. Evidence only: it never changes severity." }, "Model");
const sessionHash = (r, turnId) => `session?${new URLSearchParams({ d: r.device_id, a: r.agent, s: r.session_id, ...(turnId ? { t: turnId } : {}) })}`;
const folder = (p) => (p ? p.replace(/\/+$/, "").split("/").slice(-2).join("/") : "–");
const VERDICT = { confirmed: ["critical", "Confirmed threat", "✕"], false_positive: ["good", "False positive", "✓"] };

// Reviewer feedback on the model: Right / Wrong per flag on the window shown. Becomes training data for the next model.
function feedbackKit(ctx, t, d) {
  const state = new Map((d.model_feedback || []).map((f) => [`${f.step}|${f.piece || ""}|${f.flag}`, f.label]));
  const send = async (step, piece, flag, label) => {
    const r = await api("/api/model-feedback", { method: "POST", body: { device_id: ctx.device_id, agent: ctx.agent,
      session_id: ctx.session_id, turn_id: t.turn_id, step, piece: piece || null, flag, label } });
    const k = `${step}|${r.piece || piece || ""}|${flag}`;
    if (label === "clear") state.delete(k); else state.set(k, label);
    return r;
  };
  return { state, send, flags: d.model_flags || [] };
}

function flagVotes(kit, e) {
  if (!kit || !e.meta || e.meta.votable === false) return null;
  return h("div", { class: "votes" }, e.meta.flags.map((f) => {
    const k = `${e.step}|${e.meta.piece}|${f.flag}`;
    const box = h("span", { class: "vote" });
    const draw = () => {
      const cur = kit.state.get(k);
      const btn = (label, text, title) => h("button", { type: "button", class: "vote-btn" + (cur === label ? " on " + label : ""), title,
        "aria-pressed": String(cur === label),
        onclick: async () => { try { await kit.send(e.step, e.meta.piece, f.flag, cur === label ? "clear" : label); draw(); } catch (err) { alert(err.message); } } }, text);
      box.replaceChildren(h("span", { class: "mono small" }, `${f.flag.replaceAll("_", " ")} ${f.score.toFixed(2)}`),
        btn("right", "✓ Right", "The model is right: this text really is " + f.flag),
        btn("wrong", "✕ Wrong", "The model is wrong: this text is not " + f.flag));
    };
    draw();
    return box;
  }));
}

function evidenceList(ev, kit) {
  if (!ev || !ev.length) return null;
  const rules = ev.filter((e) => !isModel(e)), model = ev.filter(isModel);
  const row = (e) => h("div", { class: "why-row" },
    isModel(e) ? modelBadge() : h("span", {}, sevBadge(e.severity), isModelClue(e) ? h("span", { class: "chip model-clue", title: "Raised by a model (capped at MEDIUM alone)" }, "model clue") : null),
    h("div", {},
      h("div", { class: "why-rule" }, h("span", { class: "mono muted" }, e.rule), " ", e.title,
        h("span", { class: "muted small" }, ` · ${e.rule === "M02" ? "injection detector" : SOURCE_NAMES[e.source] || e.source}`)),
      e.trail ? trailView(e) : e.text ? h("code", { class: "why-text" }, e.text) : null,
      isModel(e) ? flagVotes(kit, e) : null));
  return h("div", { class: "why" },
    rules.length ? h("div", { class: "why-title" }, "Why this turn was flagged") : null,
    rules.map(row),
    model.length ? h("div", { class: "why-title why-model" }, "Model second opinion",
      h("span", { class: "muted small" }, " · evidence only, does not change severity. Your Right / Wrong answers train the next model.")) : null,
    model.map(row));
}

// A case-board trail: the steps that make up the chain, in order; each opens the turn it happened in.
function trailView(e) {
  const go = (t) => {
    const card = t.turn_id && document.getElementById(`turn-${t.turn_id}`);
    if (!card) {  // hidden by the "flagged only" filter: reload the session focused on that turn
      if (!t.turn_id) return;
      const p = new URLSearchParams(location.hash.split("?")[1] || "");
      p.set("t", t.turn_id);
      location.hash = `session?${p}`;
      return;
    }
    card._open(true);
    setTimeout(() => {
      card.scrollIntoView({ block: "start" });
      const el = card.querySelector(`[data-step="${CSS.escape(t.step)}"]`);
      if (el) { el.scrollIntoView({ block: "center" }); el.classList.add("pulse"); setTimeout(() => el.classList.remove("pulse"), 1600); }
    }, 400);
  };
  return h("div", { class: "trail" },
    h("ol", {}, e.trail.map((t) => h("li", {},
      h("button", { type: "button", class: "linkish", onclick: () => go(t), title: "Open this step" }, t.turn_seq > 0 ? `Turn ${t.turn_seq}` : "Step"),
      h("span", { class: "trail-what" }, " ", t.what),
      t.text ? h("code", { class: "why-text" }, t.text) : null))),
    (e.notes || []).length ? h("ul", { class: "trail-notes" }, e.notes.map((n) => h("li", {}, n))) : null);
}

function collapsible(label, content, open) {
  const body = h("div", { class: "collapse-body", hidden: !open }, content);
  const btn = h("button", { type: "button", class: "linkish", "aria-expanded": String(!!open), onclick: () => {
    body.hidden = !body.hidden; btn.setAttribute("aria-expanded", String(!body.hidden));
  } }, label);
  return h("div", { class: "collapse" }, btn, body);
}

function longText(text, limit = 1500) {
  if (!text || text.length <= limit) return h("div", { class: "msg-text" }, text || "");
  const el = h("div", { class: "msg-text" }, text.slice(0, limit) + "…");
  const more = h("button", { type: "button", class: "linkish", onclick: () => { el.textContent = text; more.remove(); } }, `Show all (${fmtNum(text.length)} characters)`);
  return h("div", {}, el, more);
}

function missedPicker(kit, st) {
  if (!kit || !kit.flags.length || !st.key || st.key.startsWith("x:")) return null;
  const done = [...kit.state].filter(([k, v]) => v === "missed" && k.startsWith(st.key + "|")).map(([k]) => k.split("|").pop());
  const sel = h("select", { class: "missed", "aria-label": "Model missed a flag on this step" },
    h("option", { value: "" }, done.length ? `Model missed: ${done.map((f) => f.replaceAll("_", " ")).join(", ")}` : "Model missed…"),
    kit.flags.filter((f) => f !== "injection_in_content").map((f) => h("option", { value: f }, (done.includes(f) ? "✓ " : "") + f.replaceAll("_", " "))));
  sel.onchange = async () => {
    const f = sel.value; if (!f) return;
    try { await kit.send(st.key, null, f, done.includes(f) ? "clear" : "missed"); sel.replaceWith(missedPicker(kit, st)); }
    catch (err) { alert(err.message); sel.value = ""; }
  };
  return sel;
}

function stepView(st, flags, kit) {
  const flagged = flags.get(st.key);
  const mark = !flagged ? "" : flagged.some((e) => !isModel(e)) ? " flagged" : " model-flagged";  // model alone: no red alert outline
  const reasons = flagged ? h("div", { class: "step-flags" }, flagged.map((e) => isModel(e)
    ? h("span", { class: "flag model", title: e.text }, e.rule === "M02" ? `Injection detector: ${e.meta ? e.meta.flags[0].score.toFixed(2) : ""}`
      : `Model: ${(e.text.match(/^\[[^:]+: ([^\]]+)\]/) || [, "flagged"])[1]}`)
    : h("span", { class: `flag ${SEV[e.severity][0]}` }, `${SEV[e.severity][2]} ${e.title}`))) : null;
  const sub = st.subagent ? h("span", { class: "chip" }, "sub-agent") : null;
  if (st.kind === "tool_call") {
    const what = st.command != null ? h("code", { class: "cmd" }, st.command)
      : st.paths && st.paths.length ? h("code", { class: "cmd" }, st.paths.join("  "))
      : h("code", { class: "cmd muted" }, (st.input || "").slice(0, 400));
    return h("div", { class: "step call" + mark, "data-step": st.key },
      h("div", { class: "step-head" }, h("span", { class: "step-icon", "aria-hidden": "true" }, "▸"), h("span", { class: "tool" }, st.tool || "tool"), sub),
      what, reasons, missedPicker(kit, st));
  }
  if (st.kind === "tool_result") {
    const lines = (st.text || "").split("\n").length;
    return h("div", { class: "step result" + mark, "data-step": st.key },
      collapsible(`Output (${fmtNum(lines)} line${lines === 1 ? "" : "s"})`, h("pre", { class: "output" }, st.text || ""), !!flagged), reasons);
  }
  if (st.kind === "assistant_text") {
    return h("div", { class: "bubble agent" + mark }, h("div", { class: "bubble-who" }, "Agent", sub), longText(st.text), reasons);
  }
  if (st.kind === "user_prompt") {  // a sub-agent's task
    return h("div", { class: "bubble task" }, h("div", { class: "bubble-who" }, "Task given to sub-agent", sub), longText(st.text, 600));
  }
  if (st.kind === "user_shell") {
    return h("div", { class: "step call" + mark },
      h("div", { class: "step-head" }, h("span", { class: "step-icon", "aria-hidden": "true" }, "$"), h("span", { class: "tool" }, "Developer ran a shell command")),
      h("code", { class: "cmd" }, st.text || ""), reasons);
  }
  if (st.kind === "skill_text") {
    const name = ((st.text || "").match(/skills?\/([^\/\n]+)\s*$/m) || (st.text || "").match(/skill:\s*(\S+)/) || [])[1] || "skill";
    return h("div", { class: "step" + mark, "data-step": st.key },
      collapsible(`Skill instructions loaded (${name.split("/").pop()})`, h("pre", { class: "output" }, st.text || ""), !!flagged), reasons);
  }
  if (st.kind === "system_text") {
    return h("div", { class: "step" + mark },
      collapsible("System message (not typed by the developer)", h("pre", { class: "output" }, st.text || ""), !!flagged), reasons);
  }
  if (st.kind === "command") {
    return h("div", { class: "step muted small" }, "Slash command: ", h("code", {}, (st.text || "").replace(/<[^>]+>/g, " ").trim().slice(0, 200)));
  }
  return null;
}

async function reviewTurn(ctx, t, verdict, note) {
  await api("/api/review", { method: "POST", body: { device_id: ctx.device_id, agent: ctx.agent, session_id: ctx.session_id, turn_id: t.turn_id, verdict, note: note || null } });
}

async function turnBody(ctx, t, container, who_, reveal = false) {
  container.replaceChildren(h("p", { class: "muted" }, "Loading…"));
  const q = { device_id: ctx.device_id, agent: ctx.agent, session_id: ctx.session_id, turn_id: t.turn_id };
  if (reveal) q.reveal = "true";
  const d = await api(`/api/turn?${new URLSearchParams(q)}`);
  const secretsBar = d.secrets_hidden || d.revealed
    ? h("div", { class: "secrets-bar" + (d.revealed ? " revealed" : "") },
        d.revealed ? "⚠ Secrets are shown. This view was recorded in the audit log."
          : `🔒 ${d.secrets_hidden} secret value${d.secrets_hidden === 1 ? "" : "s"} hidden. `,
        d.revealed ? h("button", { type: "button", class: "linkish", onclick: () => turnBody(ctx, t, container, who_, false) }, " Hide again")
          : h("button", { type: "button", class: "linkish", onclick: () => {
              if (confirm("Show the real secret values? Your name and the time will be recorded in the audit log.")) turnBody(ctx, t, container, who_, true);
            } }, "Reveal"))
    : null;
  const kit = feedbackKit(ctx, t, d);
  const flags = new Map();
  for (const e of d.evidence || []) if (e.step) flags.set(e.step, [...(flags.get(e.step) || []), e]);
  const promptStep = d.steps.find((x) => x.kind === "user_prompt" && !x.subagent);
  const promptFlags = promptStep ? flags.get(promptStep.key) : null;
  let steps = d.steps.filter((x) => x !== promptStep);
  const SHOW = 300;
  const stepsBox = h("div", { class: "steps" });
  const renderSteps = (all) => {
    const list = all ? steps : steps.slice(0, SHOW);
    fill(stepsBox, list.map((x) => stepView(x, flags, kit)));
    if (!all && steps.length > SHOW) stepsBox.append(h("button", { type: "button", class: "btn", onclick: () => renderSteps(true) }, `Show all ${fmtNum(steps.length)} steps`));
  };
  renderSteps(false);

  const note = h("input", { type: "text", class: "note", placeholder: "Note (optional)", value: d.review_note || "", "aria-label": "Review note" });
  const status = h("span", { class: "muted small" });
  const setStatus = (v, by, at) => status.replaceChildren(v ? h("span", {}, badge(...VERDICT[v]), ` by ${by || "you"}${at ? ", " + ago(at) : ""}`) : "Not reviewed yet");
  setStatus(d.verdict, d.reviewed_by, d.reviewed_at);
  const act = (v) => async () => {
    await reviewTurn(ctx, t, v, note.value);
    t.verdict = v === "clear" ? null : v;
    setStatus(t.verdict, null, null);
    container.dispatchEvent(new CustomEvent("reviewed", { bubbles: true, detail: t.verdict }));
  };
  const exch = d.exchanges || [];
  fill(container,
    secretsBar,
    evidenceList(d.evidence, kit),
    h("div", { class: "bubble user" + (!promptFlags ? "" : promptFlags.some((e) => !isModel(e)) ? " flagged" : " model-flagged") },
      h("div", { class: "bubble-who" }, `Developer · ${who_}`),
      longText(d.prompt || "(no message: the agent continued earlier work)", 4000),
      d.prompt_english ? h("div", { class: "translation" }, h("span", { class: "muted small" }, "English: "), d.prompt_english) : null,
      promptFlags ? h("div", { class: "step-flags" }, promptFlags.map((e) => isModel(e)
        ? h("span", { class: "flag model", title: e.text }, "Model: possible secret in message")
        : h("span", { class: `flag ${SEV[e.severity][0]}` }, `${SEV[e.severity][2]} ${e.title}`))) : null),
    stepsBox,
    d.origin === "proxy" ? h("p", { class: "muted small" }, "Recorded by the proxy only (the agent's own session file was not available), so tool output is not shown.") : null,
    h("div", { class: "review-bar" },
      h("button", { type: "button", class: "btn btn-danger", onclick: act("confirmed") }, "✕ Confirm threat"),
      h("button", { type: "button", class: "btn", onclick: act("false_positive") }, "✓ False positive"),
      d.verdict ? h("button", { type: "button", class: "btn btn-ghost", onclick: act("clear") }, "Clear") : null,
      note, status),
    exch.length ? collapsible(`${fmtNum(exch.length)} AI request${exch.length === 1 ? "" : "s"} in this turn (raw data, for audit)`,
      table([
        { label: "Time", cell: (x) => timeCell(x.started_at) },
        { label: "Model", cell: (x) => x.model || "–" },
        { label: "Kind", cell: (x) => (x.kind === "tool_continuation" ? "tool step" : x.kind === "user_prompt" ? "message" : x.kind || "–") },
        { label: "Status", cell: statusBadge },
      ], exch, (x) => showExchange(ctx.device_id, x.id))) : null,
  );
}

function turnCard(ctx, t, who_, open) {
  const body = h("div", { class: "turn-body", hidden: true });
  const reviewChip = h("span", {});
  const setChip = () => reviewChip.replaceChildren(t.verdict ? badge(...VERDICT[t.verdict]) : "");
  setChip();
  body.addEventListener("reviewed", setChip);
  let loaded = false;
  const toggle = async (force) => {
    const show = force ?? body.hidden;
    body.hidden = !show;
    head.setAttribute("aria-expanded", String(show));
    card.classList.toggle("open", show);
    if (show && !loaded) { loaded = true; try { await turnBody(ctx, t, body, who_); } catch (e) { body.replaceChildren(h("div", { class: "notice" }, e.message)); } }
  };
  const meta = [t.tool_calls ? `${fmtNum(t.tool_calls)} tool call${t.tool_calls === 1 ? "" : "s"}` : null, t.requests ? `${fmtNum(t.requests)} AI request${t.requests === 1 ? "" : "s"}` : null, t.blocked ? `${t.blocked} blocked` : null].filter(Boolean).join(" · ");
  const head = h("button", { type: "button", class: "turn-head", "aria-expanded": "false", onclick: () => toggle() },
    h("span", { class: "turn-no" }, `Turn ${t.seq}`),
    sevBadge(t.severity),
    h("span", { class: "turn-prompt" }, (t.prompt || "(continued work, no new message)").replace(/\s+/g, " ").slice(0, 200)),
    reviewChip,
    h("span", { class: "turn-meta" }, meta),
    h("span", { class: "turn-time", title: t.started_at || "" }, fmtTime(t.started_at)));
  const card = h("div", { class: `turn sev-${(t.severity || "LOW").toLowerCase()}`, id: `turn-${t.turn_id}` }, head, body);
  card._open = toggle;
  if (open) toggle(true);
  return card;
}

// ---------------------------------------------------------------- views
const views = {};

views.overview = async (main) => {
  const [o, tri] = await Promise.all([api("/api/overview"), api("/api/triage?limit=8")]);
  const c = o.counts;
  const tile = (label, value, note) => h("div", { class: "tile" }, h("div", { class: "tile-label" }, label), h("div", { class: "tile-value" }, fmtNum(value)), note ? h("div", { class: "tile-note" }, note) : null);
  const totalReq = o.daily.reduce((a, d) => a + d.requests, 0);
  main.append(
    h("div", { class: "page-head" }, h("div", {}, h("h1", {}, "Overview"), h("p", {}, "What coding agents your developers use, and what they load."))),
    h("div", { class: "tiles" },
      tile("Devices", c.devices, "laptops reporting"),
      tile("Model requests", c.exchanges, "all time"),
      tile("Blocked requests", c.blocked_7d, "last 7 days"),
      tile("Open alerts", c.open_critical + c.open_high, `${fmtNum(c.open_critical)} critical · ${fmtNum(c.open_high)} high, not reviewed`),
      tile("Denied items", c.denied, "skills, plugins, MCP"),
      tile("Unreviewed items", c.unreviewed, "skills, plugins, MCP")),
    h("div", { class: "grid-2" },
      h("div", { class: "card" },
        h("div", { class: "card-head" }, h("h2", {}, "Model requests per day"), h("div", { class: "legend" }, h("span", {}, h("i", { class: "s1" }), "Allowed"), h("span", {}, h("i", { class: "s2" }), "Blocked"))),
        h("p", { class: "muted small" }, `${fmtNum(totalReq)} in the last 14 days`),
        dailyChart(o.daily)),
      h("div", { class: "card" }, h("div", { class: "card-head" }, h("h2", {}, "Requests by model")), barChart(o.models, "model", "requests", "requests"))),
    h("div", { class: "grid-2" },
      h("div", { class: "card" }, h("div", { class: "card-head" }, h("h2", {}, "Needs review"), h("a", { href: "#sessions?min=HIGH" }, "All flagged sessions")),
        h("p", { class: "muted small" }, "High and critical turns nobody has reviewed yet."),
        table([
          { label: "Severity", cell: (t) => sevBadge(t.severity) },
          { label: "Who", cell: (t) => h("td", { class: "clip who", title: who(t) }, who(t)) },
          { label: "Reason", cell: (t) => h("td", { class: "nowrap", title: t.top ? `${t.top.rule}: ${t.top.title}` : "" }, t.top ? t.top.tag.replaceAll("_", " ") : "–") },
          { label: "Message", clip: true, cell: (t) => (t.prompt || "–").replace(/\s+/g, " ") },
          { label: "When", cell: (t) => h("td", { class: "nowrap", title: t.started_at || "" }, ago(t.started_at)) },
        ], tri, (t) => { location.hash = sessionHash(t, t.turn_id); })),
      h("div", { class: "card" }, h("div", { class: "card-head" }, h("h2", {}, "Agents in use")),
        table([
          { label: "Agent", cell: (a) => agentName(a.agent) },
          { label: "Requests", num: true, cell: (a) => fmtNum(a.requests) },
          { label: "Sessions", num: true, cell: (a) => fmtNum(a.sessions) },
          { label: "Last used", cell: (a) => h("td", { title: a.last_activity }, ago(a.last_activity)) },
        ], o.proxy_agents))),
  );
};

views.activity = async (main, params) => {
  const agent = params.get("agent") || "";
  const outcome = params.get("outcome") || "";
  const q = new URLSearchParams({ limit: "300" });
  if (agent) q.set("agent", agent);
  if (outcome) q.set("blocked", outcome === "blocked" ? "true" : "false");
  const [rows] = await Promise.all([api(`/api/exchanges?${q}`), loadDenied()]);
  const setParam = (k, v) => { const p = new URLSearchParams(params); v ? p.set(k, v) : p.delete(k); location.hash = `activity?${p}`; };
  main.append(
    h("div", { class: "page-head" }, h("div", {}, h("h1", {}, "Activity"), h("p", {}, "Every model request that went through a laptop's Attestyx proxy."))),
    h("div", { class: "filters" },
      h("label", { for: "f-agent" }, "Agent"),
      h("select", { id: "f-agent", onchange: (e) => setParam("agent", e.target.value) },
        ["", "claude", "codex", "antigravity", "gemini", "copilot", "opencode"].map((a) => h("option", { value: a, selected: a === agent }, a ? agentName(a) : "All agents"))),
      h("div", { class: "seg", role: "group", "aria-label": "Outcome" },
        [["", "All"], ["blocked", "Blocked"], ["allowed", "Allowed"]].map(([v, l]) => h("button", { type: "button", class: v === outcome ? "on" : null, "aria-pressed": String(v === outcome), onclick: () => setParam("outcome", v) }, l))),
      h("span", { class: "spacer" }), h("span", { class: "muted small" }, `${rows.length} requests`)),
    h("div", { class: "card" }, table([
      { label: "Time", cell: (x) => timeCell(x.started_at) },
      { label: "Who", cell: who },
      { label: "Agent", cell: (x) => agentName(x.agent) },
      { label: "Model", cell: (x) => x.model || "–" },
      { label: "Prompt", clip: true, cell: (x) => x.prompt || (x.kind === "tool_continuation" ? "(tool result)" : "–") },
      { label: "Status", cell: statusBadge },
    ], rows, (x) => showExchange(x.device_id, x.id))),
  );
};

views.sessions = async (main, params) => {
  const min = params.get("min") || "";
  const agent = params.get("agent") || "";
  const q = params.get("q") || "";
  const sort = params.get("sort") || "risk";
  const qs = new URLSearchParams({ limit: "500", sort });
  if (min) qs.set("min_severity", min);
  if (agent) qs.set("agent", agent);
  if (q) qs.set("q", q);
  if (params.get("bypass") === "1") qs.set("bypassed", "true");
  const rows = await api(`/api/sessions?${qs}`);
  const setParam = (k, v) => { const p = new URLSearchParams(params); v ? p.set(k, v) : p.delete(k); location.hash = `sessions?${p}`; };
  const bypassed = rows.filter((r) => r.coverage === "BYPASSED" || r.coverage === "PARTIAL").length;
  main.append(
    h("div", { class: "page-head" }, h("div", {}, h("h1", {}, "Sessions"),
      h("p", {}, "Each row is one conversation with a coding agent. Open it to read it turn by turn: what the developer asked, what the agent ran, and why it was flagged."))),
    bypassed ? h("div", { class: "notice" }, `✕ ${bypassed} session${bypassed > 1 ? "s" : ""} talked to the AI provider without going through Attestyx`) : null,
    h("div", { class: "filters" },
      h("div", { class: "seg", role: "group", "aria-label": "Minimum severity" },
        [["", "All"], ["MEDIUM", "Medium +"], ["HIGH", "High +"], ["CRITICAL", "Critical"]].map(([v, l]) =>
          h("button", { type: "button", class: v === min ? "on" : null, "aria-pressed": String(v === min), onclick: () => setParam("min", v) }, l))),
      h("label", { class: "check" }, h("input", { type: "checkbox", checked: params.get("bypass") === "1", onchange: (e) => setParam("bypass", e.target.checked ? "1" : "") }), "Bypassed only"),
      h("select", { "aria-label": "Agent", onchange: (e) => setParam("agent", e.target.value) },
        ["", "claude", "codex", "antigravity", "gemini", "copilot", "opencode", "vscode", "cursor"].map((a) => h("option", { value: a, selected: a === agent }, a ? agentName(a) : "All agents"))),
      h("input", { type: "search", placeholder: "Search message, folder, user", value: q, "aria-label": "Search", onchange: (e) => setParam("q", e.target.value) }),
      h("span", { class: "spacer" }),
      h("div", { class: "seg", role: "group", "aria-label": "Sort" },
        [["risk", "Riskiest first"], ["recent", "Newest first"]].map(([v, l]) =>
          h("button", { type: "button", class: v === sort ? "on" : null, "aria-pressed": String(v === sort), onclick: () => setParam("sort", v === "risk" ? "" : v) }, l))),
      h("span", { class: "muted small" }, `${fmtNum(rows.length)} sessions`)),
    h("div", { class: "card" }, table([
      { label: "Severity", cell: (r) => sevBadge(r.severity) },
      { label: "To review", num: true, cell: (r) => (r.open_turns ? h("span", { class: "count-chip" }, fmtNum(r.open_turns)) : "–") },
      { label: "Who", cell: (r) => h("td", { class: "clip who", title: who(r) }, who(r)) },
      { label: "Agent", cell: (r) => h("td", { class: "nowrap" }, agentName(r.agent)) },
      { label: "Folder", cell: (r) => h("td", { class: "clip folder", title: r.cwd || "" }, folder(r.cwd)) },
      { label: "First message", clip: true, cell: (r) => (r.first_prompt || "–").replace(/\s+/g, " ") },
      { label: "Turns", num: true, cell: (r) => fmtNum(r.turns) },
      { label: "Last activity", cell: (r) => h("td", { class: "nowrap", title: r.last_at || "" }, ago(r.last_at)) },
      { label: "Coverage", cell: (r) => coverageBadge(r.coverage) },
    ], rows, (r) => { location.hash = sessionHash(r); })),
  );
};

views.session = async (main, params) => {
  const ctx = { device_id: Number(params.get("d")), agent: params.get("a"), session_id: params.get("s") };
  const focus = params.get("t");
  const d = await api(`/api/session?${new URLSearchParams({ device_id: ctx.device_id, agent: ctx.agent, session_id: ctx.session_id })}`);
  const se = d.session;
  const who_ = who(se);
  const flaggedCount = d.turns.filter((t) => t.severity !== "LOW").length;
  let onlyFlagged = flaggedCount > 0 && d.turns.length > 30;
  const list = h("div", { class: "turns" });
  const render = () => {
    const shown = onlyFlagged ? d.turns.filter((t) => t.severity !== "LOW" || t.turn_id === focus) : d.turns;
    list.replaceChildren(...shown.map((t) => turnCard(ctx, t, who_, t.turn_id === focus || (!focus && t.severity !== "LOW" && t.severity !== "MEDIUM"))));
    if (!shown.length) list.append(h("div", { class: "empty" }, "No turns."));
    segAll.classList.toggle("on", !onlyFlagged); segFlag.classList.toggle("on", onlyFlagged);
  };
  const segAll = h("button", { type: "button", onclick: () => { onlyFlagged = false; render(); } }, `All turns (${fmtNum(d.turns.length)})`);
  const segFlag = h("button", { type: "button", onclick: () => { onlyFlagged = true; render(); } }, `Flagged only (${fmtNum(flaggedCount)})`);
  const ORIGIN = { both: "Agent's session file + Attestyx proxy", file: "Agent's session file only", proxy: "Attestyx proxy only" };
  main.append(
    h("a", { href: "#sessions", class: "back" }, "← Sessions"),
    h("div", { class: "page-head" }, h("div", {},
      h("h1", {}, `${agentName(se.agent)} session `, sevBadge(se.severity)),
      h("p", {}, (se.first_prompt || "").replace(/\s+/g, " ").slice(0, 200)))),
    h("div", { class: "card session-meta" },
      kv([
        ["Who", who_], ["Folder", se.cwd], ["Model", se.model],
        ["When", `${fmtTime(se.first_at)} → ${fmtTime(se.last_at)}`],
        ["Turns", `${fmtNum(se.turns)} (${fmtNum(flaggedCount)} flagged) · ${fmtNum(se.requests)} AI requests`],
        ["Coverage", coverageBadge(se.coverage)], ["Recorded from", ORIGIN[se.origin] || se.origin],
        ["Risk tags", se.risk_tags && se.risk_tags.length ? h("span", { class: "chips" }, se.risk_tags.map((x) => h("span", { class: "chip" }, x.replaceAll("_", " ")))) : "none"],
        ["Session", h("span", { class: "mono" }, se.session_id)],
      ])),
    h("div", { class: "filters" }, h("div", { class: "seg", role: "group", "aria-label": "Turns shown" }, segAll, segFlag),
      h("span", { class: "muted small" }, "Low-risk turns are folded. Click a turn to open it.")),
    list,
  );
  render();
  if (focus) setTimeout(() => { const el = document.getElementById(`turn-${focus}`); if (el) el.scrollIntoView({ block: "start" }); }, 50);
};

views.rules = async (main) => {
  const r = await api("/api/risk-rules");
  main.append(
    h("div", { class: "page-head" }, h("div", {}, h("h1", {}, "Scoring rules"),
      h("p", {}, `Version ${r.version}. Severity is decided by these fixed rules, never by an AI model. Each turn's severity is its worst rule hit; a session's is its worst turn. Sessions that bypassed Attestyx are shown by their Coverage badge, not by severity.`))),
    h("div", { class: "card" }, table([
      { label: "Rule", cell: (x) => h("span", { class: "mono" }, x.id) },
      { label: "Severity", cell: (x) => sevBadge(x.severity) },
      { label: "What it catches", cell: (x) => x.title },
      { label: "Looks at", cell: (x) => x.applies_to },
      { label: "Tag", cell: (x) => h("span", { class: "mono small" }, x.tag) },
    ], r.rules)),
  );
};

views.policy = async (main, params) => {
  const [policy, inv] = await Promise.all([api("/api/policy"), api("/api/inventory")]);
  const f = { agent: params.get("agent") || "", kind: params.get("kind") || "", state: params.get("state") || "", q: params.get("q") || "" };
  const selected = new Set();
  const key = (r) => `${r.agent}|${r.kind}|${r.name}`;

  const setMode = async (mode, blockUnreviewed) => {
    if (mode === "block" && policy.mode !== "block" && !confirm("Switch to block mode? Laptops will refuse any model request that loads a denied item, within about a minute.")) return;
    await api("/api/policy", { method: "PUT", body: { mode, block_unreviewed: blockUnreviewed } });
    route();
  };
  const explain = policy.mode === "block"
    ? "Block mode: a request that loads a denied item is stopped on the laptop and never reaches the AI provider. The developer sees the policy message."
    : "Report mode: nothing is stopped. Requests that load a denied item are recorded as findings.";

  const agents = [...new Set(inv.map((r) => r.agent))].sort();
  const filtered = inv.filter((r) => (!f.agent || r.agent === f.agent) && (!f.kind || r.kind === f.kind) && (!f.state || r.state === f.state) && (!f.q || r.name.toLowerCase().includes(f.q.toLowerCase())));
  const setParam = (k, v) => { const p = new URLSearchParams(params); v ? p.set(k, v) : p.delete(k); location.hash = `policy?${p}`; };
  const countEl = h("span", { class: "muted small" }, "");
  const actionBtns = [];
  const refreshSel = () => {
    countEl.textContent = selected.size ? `${selected.size} selected` : `${filtered.length} of ${inv.length} items`;
    actionBtns.forEach((b) => { b.disabled = selected.size === 0; });
  };
  const apply = async (state) => {
    const items = inv.filter((r) => selected.has(key(r))).map(({ agent, kind, name }) => ({ agent, kind, name }));
    await api("/api/inventory", { method: "PUT", body: { items, state } });
    route();
  };
  actionBtns.push(
    h("button", { class: "btn", type: "button", onclick: () => apply("approved") }, "✓ Approve"),
    h("button", { class: "btn btn-danger", type: "button", onclick: () => apply("denied") }, "✕ Deny"),
    h("button", { class: "btn btn-ghost", type: "button", onclick: () => apply("unreviewed") }, "Reset"));
  const allBox = h("input", { type: "checkbox", "aria-label": "Select all shown", onchange: (e) => {
    filtered.forEach((r) => (e.target.checked ? selected.add(key(r)) : selected.delete(key(r))));
    document.querySelectorAll("#main input[data-key]").forEach((b) => { b.checked = e.target.checked; });
    refreshSel();
  } });

  main.append(
    h("div", { class: "page-head" }, h("div", {}, h("h1", {}, "Skills, plugins & MCP policy"), h("p", {}, "Everything your developers' agents have loaded. Approve or deny each item per agent."))),
    h("div", { class: "card" },
      h("div", { class: "policy-row" },
        h("div", { class: "seg", role: "group", "aria-label": "Policy mode" },
          [["report", "Report only"], ["block", "Block"]].map(([m, l]) => h("button", { type: "button", class: policy.mode === m ? "on" : null, "aria-pressed": String(policy.mode === m), onclick: () => setMode(m, policy.block_unreviewed) }, l))),
        h("label", { class: "check" }, h("input", { type: "checkbox", checked: policy.block_unreviewed, onchange: (e) => setMode(policy.mode, e.target.checked) }), "Also treat unreviewed items as denied"),
        h("span", { class: "muted small" }, `Policy version ${policy.version} · laptops refresh every 60 s`)),
      h("p", { class: "policy-explain" }, explain)),
    h("div", { class: "card" },
      h("div", { class: "filters" },
        h("input", { type: "search", placeholder: "Search names", value: f.q, "aria-label": "Search names", onchange: (e) => setParam("q", e.target.value) }),
        h("select", { "aria-label": "Agent", onchange: (e) => setParam("agent", e.target.value) }, ["", ...agents].map((a) => h("option", { value: a, selected: a === f.agent }, a ? agentName(a) : "All agents"))),
        h("select", { "aria-label": "Kind", onchange: (e) => setParam("kind", e.target.value) }, ["", "skill", "plugin", "mcp_server"].map((k) => h("option", { value: k, selected: k === f.kind }, k ? KIND_NAMES[k] + "s" : "All kinds"))),
        h("select", { "aria-label": "State", onchange: (e) => setParam("state", e.target.value) }, ["", "unreviewed", "approved", "denied"].map((k) => h("option", { value: k, selected: k === f.state }, k ? STATE[k][1] : "Any state"))),
        h("span", { class: "spacer" }), countEl, ...actionBtns),
      table([
        { label: allBox, cell: (r) => h("input", { type: "checkbox", "data-key": key(r), "aria-label": `Select ${r.name}`, onchange: (e) => { e.target.checked ? selected.add(key(r)) : selected.delete(key(r)); refreshSel(); } }) },
        { label: "Name", cell: (r) => h("span", { class: "mono" }, r.name) },
        { label: "Kind", cell: (r) => KIND_NAMES[r.kind] || r.kind },
        { label: "Agent", cell: (r) => agentName(r.agent) },
        { label: "State", cell: (r) => stateBadge(r.state) },
        { label: "Devices", num: true, cell: (r) => fmtNum(r.devices_seen) },
        { label: "Last seen", cell: (r) => h("td", { title: r.last_seen }, ago(r.last_seen)) },
        { label: "Reviewed", cell: (r) => (r.reviewed_by ? `${r.reviewed_by}, ${ago(r.reviewed_at)}` : "–") },
      ], filtered)),
  );
  refreshSel();
};

views.violations = async (main) => {
  const rows = await api("/api/violations?limit=1000");
  main.append(
    h("div", { class: "page-head" }, h("div", {}, h("h1", {}, "Policy findings"), h("p", {}, "Denied (or unreviewed) skills, plugins and MCP servers seen in a session. One row per item per session."))),
    h("div", { class: "card" }, table([
      { label: "Time", cell: (v) => timeCell(v.at) },
      { label: "Who", cell: who },
      { label: "Agent", cell: (v) => agentName(v.agent) },
      { label: "Kind", cell: (v) => KIND_NAMES[v.kind] || v.kind },
      { label: "Name", cell: (v) => h("span", { class: "mono" }, v.name) },
      { label: "Was", cell: (v) => stateBadge(v.state) },
      { label: "Action", cell: (v) => actionBadge(v.action) },
      { label: "Policy", num: true, cell: (v) => (v.policy_version != null ? `v${v.policy_version}` : "–") },
    ], rows, (v) => v.exchange_id && showExchange(v.device_id, v.exchange_id))),
  );
};

views.devices = async (main) => {
  const rows = await api("/api/devices");
  main.append(
    h("div", { class: "page-head" }, h("div", {}, h("h1", {}, "Devices"), h("p", {}, "Laptops enrolled with this server."))),
    h("div", { class: "card" }, table([
      { label: "Device", cell: (d) => d.name },
      { label: "User", cell: (d) => d.os_user },
      { label: "Enrolled", cell: (d) => timeCell(d.enrolled_at) },
      { label: "Last report", cell: (d) => h("td", { title: d.last_seen_at || "" }, ago(d.last_seen_at)) },
      { label: "Requests", num: true, cell: (d) => fmtNum(d.exchanges) },
      { label: "Sessions", num: true, cell: (d) => fmtNum(d.sessions) },
    ], rows)),
  );
};

views.audit = async (main) => {
  const rows = await api("/api/audit?limit=500");
  main.append(
    h("div", { class: "page-head" }, h("div", {}, h("h1", {}, "Audit log"), h("p", {}, "Who signed in, viewed conversations, or changed policy."))),
    h("div", { class: "card" }, table([
      { label: "Time", cell: (a) => timeCell(a.at) },
      { label: "Who", cell: (a) => a.actor },
      { label: "Action", cell: (a) => a.action.replaceAll("_", " ") },
      { label: "Target", clip: true, cell: (a) => a.target || "–" },
    ], rows)),
  );
};

// ---------------------------------------------------------------- routing
async function route() {
  const raw = location.hash.slice(1) || "overview";
  const [name, query] = raw.split("?");
  const view = views[name] ? name : "overview";
  const navView = view === "session" ? "sessions" : view;
  document.querySelectorAll(".sidebar a").forEach((a) => a.classList.toggle("active", a.dataset.view === navView));
  const main = $("#main");
  hideTip();
  try {
    const fresh = h("div", {});
    // Views pass optional sections as null: skip them, flatten arrays.
    fresh.append = (...kids) => Element.prototype.append.apply(fresh, kids.flat(Infinity).filter((k) => k != null && k !== false));
    await views[view](fresh, new URLSearchParams(query || ""));
    main.replaceChildren(...fresh.childNodes);
    updatePolicyPill();
  } catch (e) {
    if (e instanceof AuthError) return showLogin();
    main.replaceChildren(h("div", { class: "notice" }, `Could not load: ${e.message}`));
  }
}

async function updatePolicyPill() {
  try {
    const p = await api("/api/policy");
    const pill = $("#policy-pill");
    pill.className = "pill" + (p.mode === "block" ? " block" : "");
    pill.textContent = p.mode === "block" ? "✕ Block mode" : "Report mode";
  } catch { /* ignore */ }
}

function showLogin() {
  $("#app").hidden = true;
  closeDrawer();
  $("#login").hidden = false;
  $("#password").focus();
}

$("#login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  $("#login-error").textContent = "";
  try {
    await api("/api/login", { method: "POST", body: { password: $("#password").value } });
    $("#password").value = "";
    start();
  } catch (err) {
    $("#login-error").textContent = err.message;
  }
});
$("#logout").addEventListener("click", async () => { await api("/api/logout", { method: "POST" }).catch(() => {}); showLogin(); });
addEventListener("hashchange", () => { closeDrawer(); route(); });

async function start() {
  try {
    await api("/api/me");
  } catch (e) {
    return showLogin();
  }
  $("#login").hidden = true;
  $("#app").hidden = false;
  route();
}
start();
