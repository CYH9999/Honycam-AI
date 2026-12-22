// The page: live data from the dashboard server, shown as text and given to the board view.
// Every string that an attacker or the LLM wrote goes through esc() or textContent.
import { PARTS } from "./parts.js";
import { SAY, speak, silence, verdict as verdictSpeech } from "./speech.js";
import { openReport, closeReport } from "./report.js";

const $ = id => document.getElementById(id);
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
// remove terminal codes, control characters and text-direction tricks
const clean = s => String(s ?? "").replace(/\x1b\[[0-9;?]*[A-Za-z]/g, "").replace(/[\x00-\x08\x0b-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]/g, "");
const hhmmss = ts => new Date(ts * 1000).toLocaleTimeString([], { hour12: false });
const ago = ts => { const s = Math.max(0, Math.round(Date.now() / 1000 - ts)); return s < 60 ? s + "s" : s < 3600 ? Math.round(s / 60) + "m" : Math.round(s / 3600) + "h"; };

const sessions = new Map();       // id -> session row (from the database)
let focus = null;                 // {ip} = one attacker, all connections · {ip, id} = one session chosen by hand
const phones = new Set();         // addresses whose last connection was a mobile browser
let gpio = null, online = false, soundOn = false, actx = null, view = null;

// ------------------------------------------------------------------ board view (3D, or 2D without WebGL)
async function makeView(force2d) {
  const opts = { onBlock: block, onHover: tip };
  if (!force2d) {
    try { view = (await import("./scene.js")).createView($("stage"), opts); view.renderer.domElement.addEventListener("webglcontextlost", () => { $("stage").querySelectorAll("canvas, .tag").forEach(e => e.remove()); makeView(true); }, { once: true }); }
    catch (e) { console.warn("3D view not available, using the 2D board:", e); $("stage").querySelectorAll("canvas, .tag").forEach(e => e.remove()); view = null; }
  }
  if (!view || force2d) { view = (await import("./board2d.js")).createView($("stage"), opts); $("bView").hidden = true; }
  window.boardStats = view.stats;
  showBoard();
}
function tip(part, x = 0, y = 0) {
  const t = $("tip"); t.hidden = !part; if (!part) return;
  const [name, where, code] = PARTS[part]; t.replaceChildren([name, where].filter(Boolean).join(" · "));
  if (part === "button") t.append(" · Block attacker");
  if (code) { const c = document.createElement("code"); c.textContent = code; t.append(" · ", c); }
  const s = $("stage"); t.style.left = Math.max(8, Math.min(x + 14, s.clientWidth - t.offsetWidth - 8)) + "px"; t.style.top = Math.max(8, y - 38) + "px";
}
function showBoard() {
  $("offline").hidden = online || !gpio;
  view?.setState(online ? gpio : null);
  const ip = gpio?.target, shows = gpio?.display?.[0] === "BLOCKED" ? gpio.display[1] : null;   // the block is on the device display now
  const blocked = focus && gpio?.blocked?.includes(focus.ip);
  if (ip) phones[gpio.target_mobile ? "add" : "delete"](ip);
  const gone = a => ({ ip: a, blocked: true, proto: "", mobile: phones.has(a) });
  view?.setAttacker(!online ? null : shows ? gone(shows) : ip ? { ip, proto: gpio.target_proto || "", mobile: !!gpio.target_mobile } : blocked ? gone(focus.ip) : null);
  $("bBlock").textContent = ip ? `Block attacker ${ip}` : "Block attacker";
  renderStages();
}

// ------------------------------------------------------------------ sound
function beep(freq, dur, when, vol = 0.18) {
  if (!soundOn || !actx) return;
  const o = actx.createOscillator(), g = actx.createGain();
  o.type = "square"; o.frequency.value = freq;
  g.gain.setValueAtTime(vol, actx.currentTime + when); g.gain.exponentialRampToValueAtTime(0.0001, actx.currentTime + when + dur);
  o.connect(g).connect(actx.destination); o.start(actx.currentTime + when); o.stop(actx.currentTime + when + dur + 0.02);
}
function alarm(kind, ev) {      // logins and downloads are heard through the buzzer pin itself
  const say = { login_success: "login", honeytoken_used: "stolen", blocked: "blocked" }[kind];
  if (soundOn && say) speak(SAY[say]);
  if (kind === "login_success") flash("Attacker logged in");
  else if (kind === "honeytoken_used") {
    flash(`STOLEN KEY USED from ${ev.src_ip}` + (ev.read_by ? `, read by ${ev.read_by}` : ""), false, 9000);
    for (let i = 0; i < 6; i++) { beep(1500, .16, i * .36, .2); beep(750, .16, i * .36 + .18, .2); }
  } else if (kind === "honeytoken_read") flash("Honeytoken read: fake cloud password opened");
  else if (kind === "blocked") { flash(`Blocked ${ev.src_ip}`); beep(520, .16, 0); beep(260, .3, .18); }
  else if (kind === "brute_force") { beep(330, .25, 0); beep(330, .25, .35); }
  else if (kind === "new_ip") beep(740, .12, 0, .1);
}
$("bSound").onclick = () => {
  actx ||= new (window.AudioContext || window.webkitAudioContext)();
  soundOn = !soundOn; $("bSound").textContent = soundOn ? "Sound on" : "Enable sound"; $("bSound").classList.toggle("on", soundOn);
  if (soundOn) beep(740, .1, 0, .08); else silence();
};
const spoken = new Map();         // ip -> verdict already spoken (the AI text arrives later with the same verdict)
function sayVerdict(m) {
  const text = verdictSpeech(m.analysis), key = m.sessions[0] + (text || [""])[0];
  if (!text || spoken.get(m.ip) === key) return;
  spoken.set(m.ip, key); if (soundOn) speak(text);
}
function flash(text, info, ms = 3500) {
  const f = $("flash"); f.textContent = text; f.classList.toggle("info", !!info); f.classList.add("show");
  clearTimeout(flash.t); flash.t = setTimeout(() => f.classList.remove("show"), ms);
}

// ------------------------------------------------------------------ actions
async function act(name) {
  try { const r = await fetch("/api/" + name, { method: "POST" }), d = await r.json(); if (!d.ok) flash(d.error || "The action failed", true); return d.ok; }
  catch { flash("The dashboard server does not answer", true); return false; }
}
function block() { act("block"); }
$("bBlock").onclick = block;
$("bView").onclick = () => view?.resetView();
const menu = open => { $("menu").hidden = !open; $("bMenu").setAttribute("aria-expanded", open); };
$("bMenu").onclick = e => { e.stopPropagation(); menu($("menu").hidden); if (!$("menu").hidden) $("mSessions").focus(); };
document.addEventListener("click", () => menu(false));
document.addEventListener("keydown", e => { if (e.key === "Escape") { if (!$("report").hidden) closeReport(); else { menu(false); drawer(false); } } });
function drawer(open) { $("drawer").classList.toggle("open", open); $("drawer").inert = !open; if (open) { renderList(); $("feed").scrollTop = 1e9; $("bClose").focus(); } }
$("mSessions").onclick = () => drawer(true); $("bClose").onclick = () => drawer(false);
$("mUnblock").onclick = async () => { if (await act("unblock")) flash("All addresses unblocked", true); };
$("mReset").onclick = () => { $("confirm").returnValue = ""; $("confirm").showModal(); };
$("confirm").onclose = async () => { if ($("confirm").returnValue === "yes" && await act("reset")) { focus = null; $("follow").checked = true; flash("Demo data cleared", true); } };
$("rPrint").onclick = () => window.print(); $("rClose").onclick = closeReport;
$("verdict").onclick = async e => {
  if (!e.target.closest("#bReport") || !focus) return;
  try { await openReport(focus, esc, clean); } catch (err) { console.warn(err); flash("The report could not be created", true); }
};
$("bFollow").onclick = () => { $("follow").checked = true; followNewest(); };
$("follow").onchange = () => { if ($("follow").checked) followNewest(); };

// ------------------------------------------------------------------ status
function pill(id, cls, text, title = "") { const el = $(id); el.className = "pill " + cls; el.textContent = text; el.title = title; }
function renderStatus(m) {
  const s = m.sensor, t = m.telegram, a = m.ai;
  if (s) {
    if (online !== s.online) { online = s.online; showBoard(); }
    pill("pSensor", s.online ? "ok" : "bad", s.online ? "sensor: online" : "sensor: offline");
    if (s.egress_blocked === true) pill("pEgress", "ok", "egress: blocked ✓"); else if (s.egress_blocked === false) pill("pEgress", "bad", "egress: OPEN");
  }
  if (t) $("pTg").hidden = t.state === "disabled";
  if (t && t.state !== "disabled") {
    const x = { ok: ["ok", "telegram: on"], not_configured: ["warn", "telegram: no token"], waiting_for_chat: ["warn", "telegram: message your bot"], checking: ["warn", "telegram: checking"], error: ["bad", "telegram: error"], offline: ["warn", "telegram: offline"] }[t.state];
    pill("pTg", x[0], x[1] + (t.queued ? ` · ${t.queued} waiting` : ""), t.error);
  }
  if (a) {
    const x = { ok: ["ok", "ai: on"], no_key: ["warn", "ai: no key"], off: ["warn", "ai: off"], error: a.error.includes("429") ? ["warn", "ai: busy, static replies"] : ["bad", "ai: error, static replies"] }[a.state];
    pill("pAi", x[0], x[1], a.error || a.model);
  }
}
function renderStats(s) {
  if (!s) return;
  $("cSessions").textContent = s.sessions; $("cLogins").textContent = s.login_attempts; $("cCmds").textContent = s.commands; $("cDl").textContent = s.downloads;
  $("allStats").innerHTML = [["Sessions", s.sessions], ["IPs", s.unique_ips], ["Logins", s.login_attempts], ["Success", s.successful_logins], ["Commands", s.commands], ["Downloads", s.downloads], ["HTTP", s.http_requests]].map(([k, v]) => `<div><b>${esc(v)}</b><small>${k}</small></div>`).join("");
}

// ------------------------------------------------------------------ attack stages (all from stored events)
function recentOf(ip) {          // the connections of the current visit: no gap longer than 10 minutes
  const rows = [...sessions.values()].filter(s => s.src_ip === ip).sort((a, b) => b.last - a.last), out = [];
  for (const s of rows) { if (out.length && out[out.length - 1].started - s.last > 600) break; out.push(s); }
  return out;
}
function renderStages() {
  const rows = focus ? (focus.id ? [sessions.get(focus.id)].filter(Boolean) : recentOf(focus.ip)) : [], set = (k, on, text) => { const li = document.querySelector(`[data-s=${k}]`); li.classList.toggle("done", !!on); li.querySelector("small").textContent = on ? text : ""; };
  const ok = rows.find(s => s.success), cmds = rows.reduce((n, s) => n + s.commands, 0), an = analysisOf(rows), blocked = focus && gpio?.blocked?.includes(focus.ip);
  set("connected", rows.length, focus?.ip); set("login", ok, ok ? `${clean(ok.username)} / ${clean(ok.password)}` : "");
  set("commands", cmds, `${cmds} recorded`); set("analysed", an, an ? (an.actor === "Unknown" ? an.severity : `${an.actor}, ${an.severity}`) : ""); set("blocked", blocked, "by GPIO25");
  renderVerdict(an, rows);
}

// ------------------------------------------------------------------ AI verdict
const RANK = { Low: 0, Medium: 1, High: 2, Critical: 3 };
function analysisOf(rows) { return rows.filter(s => s.analysis).sort((a, b) => RANK[b.analysis.severity] - RANK[a.analysis.severity] || b.last - a.last)[0]?.analysis || null; }
let shownVerdict = null;
function renderVerdict(a, rows) {
  const key = a ? JSON.stringify(a) : rows.length ? "wait" : "none"; if (key === shownVerdict) return; shownVerdict = key;
  if (!a) { $("verdict").innerHTML = `<div class="top"><h2>AI verdict</h2></div><p>${rows.length ? "No verdict yet. The analysis runs when the session ends, when the attacker is blocked, or after a few commands." : "Waiting for the first attacker."}</p>`; return; }
  $("verdict").innerHTML = `<div class="top"><h2>AI verdict</h2><span class="sev ${esc(a.severity)}">${esc(a.severity)}</span><span class="actor">${a.actor === "Unknown" ? "Bot or human: unknown" : esc(a.actor)}</span><span class="src">Text: ${a.source === "AI" ? "AI" : "Rules"}</span><button id="bReport">Incident report</button></div>
    <div class="goal">${esc(clean(a.goal))}</div>${a.summary ? `<p>${esc(clean(a.summary))}</p>` : ""}
    <div class="tech">${a.techniques.map(t => `<span title="${esc(clean(t.evidence))}"><b>${esc(t.id)}</b> ${esc(t.name)}</span>`).join("")}</div>${a.defence ? `<p><b>Defence:</b> ${esc(clean(a.defence))}</p>` : ""}
    <ul>${a.reasons.map(r => `<li>${esc(clean(r))}</li>`).join("")}</ul>`;
  $("verdict").scrollTop = 0;
}

// ------------------------------------------------------------------ terminal
function line(ev) {
  const t = `<span class="t">${hhmmss(ev.ts)}</span> `, c = s => esc(clean(s));
  switch (ev.type) {
    case "session_start": return `<div class="sys">${t}connection from ${c(ev.src_ip)} (${c(ev.proto)}) ${c(ev.client).slice(0, 160)}</div>`;
    case "login_attempt": return `<div class="${ev.success ? "ok" : "bad"}">${t}login ${c(ev.username)} / ${c(ev.password)} → ${ev.success ? "ACCEPTED" : "rejected"}</div>`;
    case "command": {
      const eng = (ev.engine || "").startsWith("ai") ? `<span class="eng ai">AI</span>` : ev.engine === "fallback" ? `<span class="eng fb" title="${esc(ev.ai_error)}">fallback</span>` : "";
      return `<div class="cmd">${c(ev.command)} <span class="t">+${(ev.think_time ?? 0).toFixed(1)}s</span>${eng}</div>` + (ev.output ? `<div class="out">${c(ev.output).replace(/\n$/, "")}</div>` : "");
    }
    case "http_request": return `<div class="req">${t}${c(ev.method)} ${c(ev.path)}</div>`;
    case "session_end": return `<div class="sys">${t}${c(ev.proto)} session closed (${c(ev.reason)}) after ${esc(ev.duration)}s</div>`;
    case "ip_blocked": return `<div class="big">${t}BLOCKED ${c(ev.src_ip)}, ${esc(ev.closed_sessions)} connection(s) closed</div>`;
    case "connection_refused": return `<div class="bad">${t}${c(ev.proto)} connection refused (blocked)</div>`;
    case "honeytoken_read": return `<div class="big">${t}HONEYTOKEN READ: the fake cloud password was opened</div>`;
    case "honeytoken_used": return `<div class="big">${t}STOLEN KEY USED from ${c(ev.src_ip)}${ev.read_by ? `, read by ${c(ev.read_by)}` : ""}</div>`;
    default: return "";
  }
}
async function show(f) {
  focus = f; const { ip, id } = f, row = id && sessions.get(id);
  $("who").innerHTML = `<b>${esc(ip)}</b> ${esc(id ? `${row?.proto || ""} session` : "all connections")}`; $("bFollow").hidden = !id && $("follow").checked;
  showBoard(); renderList();
  const r = await fetch(id ? `/api/session/${encodeURIComponent(id)}` : `/api/attacker/${encodeURIComponent(ip)}`).then(r => r.json()).catch(() => ({ events: [] }));
  if (focus !== f) return;
  let evs = r.events;
  if (!id) { const first = Math.min(...recentOf(ip).map(s => s.started)); evs = evs.filter(e => e.ts >= first - 1); }
  $("term").innerHTML = evs.map(line).join("") || `<div class="empty">No events.</div>`; bottom();
}
function bottom() { $("termBox").scrollTop = 1e9; }
function append(ev) {
  const box = $("termBox"), stick = box.scrollHeight - box.scrollTop - box.clientHeight < 60, html = line(ev); if (!html) return;
  $("term").querySelector(".empty")?.remove(); $("term").insertAdjacentHTML("beforeend", html);
  while ($("term").children.length > 500) $("term").firstChild.remove(); if (stick) bottom();
}
function idle() { focus = null; $("who").textContent = ""; $("bFollow").hidden = true; $("term").innerHTML = `<div class="empty">No connections yet. The terminal follows the first attacker automatically.</div>`; showBoard(); }
function followNewest() { const s = [...sessions.values()].sort((a, b) => b.last - a.last)[0]; if (s) show({ ip: s.src_ip }); else idle(); }
// A new visitor does not take the screen away from an attacker who is logged in right now.
function shouldFollow(ev) {
  if (!$("follow").checked || !ev.src_ip || focus?.ip === ev.src_ip) return false;
  const busy = focus && [...sessions.values()].some(s => s.src_ip === focus.ip && s.success && isLive(s) && s.proto !== "http");
  if (ev.type === "honeytoken_used" || (ev.type === "login_attempt" && ev.success && ev.proto !== "http")) return true;
  return !busy && (ev.type === "session_start" || (ev.type === "login_attempt" && ev.success));
}

// ------------------------------------------------------------------ drawer
const isLive = s => !s.ended && Date.now() / 1000 - s.last < 900;
function renderList() {
  if (!$("drawer").classList.contains("open")) return;
  const rows = [...sessions.values()].sort((a, b) => b.last - a.last);
  $("list").innerHTML = rows.map(s => {
    const cred = s.success ? `<span class="cred">${esc(clean(s.username))}:${esc(clean(s.password))}</span>` : s.login_attempts ? `${s.login_attempts} failed login${s.login_attempts > 1 ? "s" : ""}` : "no login";
    const sel = focus && (focus.id ? focus.id === s.id : focus.ip === s.src_ip);
    return `<button class="sess ${sel ? "sel" : ""}" data-id="${esc(s.id)}"><span class="dot ${isLive(s) ? "live" : ""}"></span><span class="proto ${esc(s.proto)}">${esc(s.proto)}</span>
      <span><span class="ip">${esc(s.src_ip)}</span><br><span class="sub">${cred}${s.analysis ? ` · ${esc(s.analysis.actor)}, ${esc(s.analysis.severity)}` : ""}</span></span><span class="meta">${s.commands} cmd<br>${ago(s.last)} ago</span></button>`;
  }).join("") || `<div class="empty">No sessions recorded.</div>`;
}
$("list").onclick = e => { const r = e.target.closest(".sess"); if (!r) return; $("follow").checked = false; show({ ip: sessions.get(r.dataset.id).src_ip, id: r.dataset.id }); drawer(false); };
function feed(ev) {
  let cls = "", txt;
  switch (ev.type) {
    case "session_start": txt = `${ev.proto} connect ${ev.src_ip}`; break;
    case "login_attempt": cls = ev.success ? "r" : ""; txt = `${ev.proto} login ${ev.username}/${ev.password} ${ev.success ? "OK" : "fail"} · ${ev.src_ip}`; break;
    case "command": cls = "a"; txt = `${ev.src_ip} $ ${ev.command}`; break;
    case "http_request": txt = `${ev.src_ip} ${ev.method} ${ev.path}`; break;
    case "session_end": txt = `${ev.proto} closed ${ev.src_ip} (${ev.reason})`; break;
    case "sensor_status": cls = "g"; txt = `sensor started · egress ${ev.egress_blocked ? "blocked" : "OPEN"}`; break;
    case "ip_blocked": cls = "r"; txt = `BLOCKED ${ev.src_ip}`; break;
    case "connection_refused": cls = "r"; txt = `refused ${ev.src_ip} (${ev.proto})`; break;
    case "ip_unblocked": cls = "g"; txt = `unblocked ${(ev.ips || []).join(", ")}`; break;
    case "honeytoken_read": cls = "r"; txt = `HONEYTOKEN READ ${ev.src_ip}`; break;
    case "honeytoken_used": cls = "r"; txt = `STOLEN KEY USED ${ev.src_ip}`; break;
    default: return;
  }
  const f = $("feed"), d = document.createElement("div"); d.className = cls; d.textContent = `${hhmmss(ev.ts)}  ${clean(txt)}`;
  f.appendChild(d); while (f.children.length > 300) f.firstChild.remove(); f.scrollTop = f.scrollHeight;
}

// ------------------------------------------------------------------ live connection
const PULSE = { login_attempt: "login", command: "command", http_request: "http", connection_refused: "refused", honeytoken_used: "alarm" };
function onEvent(m) {
  const ev = m.event;
  if (m.session) sessions.set(m.session.id, { ...sessions.get(m.session.id), ...m.session });
  renderStatus(m); renderStats(m.stats); feed(ev);
  if (PULSE[ev.type]) view?.pulse(PULSE[ev.type]);
  if (ev.type === "ip_blocked" || ev.type === "connection_refused") view?.shield();
  if (shouldFollow(ev)) show({ ip: ev.src_ip });
  else if (focus && (focus.id ? ev.session === focus.id : ev.src_ip === focus.ip)) append(ev);
  renderStages(); renderList();
  if (m.alarm) alarm(m.alarm, ev);
}
function setGpio(g) { if (g?.pins?.[24] && !gpio?.pins?.[24]) beep(2300, .12, 0, .12); gpio = g; showBoard(); }
function connect() {
  const ws = new WebSocket(`ws://${location.host}/ws`);
  ws.onopen = () => pill("pWs", "ok", "dashboard: live");
  ws.onclose = () => { pill("pWs", "bad", "dashboard: reconnecting"); online = false; showBoard(); setTimeout(connect, 2000); };
  ws.onmessage = e => {
    const m = JSON.parse(e.data);
    if (m.kind === "gpio") setGpio(m.gpio);
    else if (m.kind === "event") onEvent(m);
    else if (m.kind === "sensor") renderStatus(m);
    else if (m.kind === "analysis") { for (const id of m.sessions) { const s = sessions.get(id); if (s) s.analysis = m.analysis; } sayVerdict(m); renderStages(); renderList(); }
    else if (m.kind === "snapshot") {
      sessions.clear(); m.sessions.forEach(s => sessions.set(s.id, s));
      gpio = m.gpio; online = m.sensor.online; renderStatus(m); renderStats(m.stats);
      $("feed").innerHTML = ""; m.events.forEach(feed);
      if (focus?.id && sessions.has(focus.id)) show(focus); else followNewest();
      renderList();
    }
  };
}
setInterval(renderList, 10000);
idle();
await makeView(new URLSearchParams(location.search).has("2d"));
connect();
