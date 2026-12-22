// Printable incident report: an overlay in the same tab. All values are escaped here.
const $ = id => document.getElementById(id);
let back = null, title = "";

export async function openReport(focus, esc, clean) {
  const q = focus.id ? `?session=${encodeURIComponent(focus.id)}` : "";
  const res = await fetch(`/api/report/${encodeURIComponent(focus.ip)}${q}`), r = await res.json();
  if (!res.ok) throw new Error(r.error);
  const c = s => esc(clean(s)), two = n => String(n).padStart(2, "0");
  const time = ts => { const d = new Date(ts * 1000); return [d.getHours(), d.getMinutes(), d.getSeconds()].map(two).join(":"); };
  const full = ts => { const d = new Date(ts * 1000); return `${d.getFullYear()}-${two(d.getMonth() + 1)}-${two(d.getDate())} ${time(ts)}`; };
  const row = (k, v) => `<tr><th scope="row">${k}</th><td>${v}</td></tr>`;
  $("sheet").innerHTML = `
    <div class="r-head"><div><h1>Incident Report</h1><div>HoneyCam AI honeypot, created ${full(r.created)}</div></div><div class="r-sev ${c(r.severity)}">${c(r.severity)}</div></div>
    <table class="r-facts">
      ${row("Attacker address", `<b>${c(r.ip)}</b>`)}
      ${row("Services", `${r.services.map(c).join(", ")} (${c(r.connections)} connection${r.connections === 1 ? "" : "s"})`)}
      ${row("Start", full(r.start))}${row("End", full(r.end))}
      ${row("Bot or human", c(r.actor))}${row("Goal", c(r.goal))}
      ${row("Blocked", r.blocked ? `Yes, at ${time(r.blocked.ts)}${r.blocked.lifted ? `. Lifted at ${time(r.blocked.lifted)}` : ""}` : "No")}
      ${row("Honeytoken", r.honeytoken.length ? r.honeytoken.map(t => `${time(t.ts)} ${c(t.text)}`).join("<br>") : "Not touched")}
    </table>
    <h2>Summary</h2>
    ${r.summary ? `<p>${c(r.summary)}</p>` : ""}<ul>${r.reasons.map(x => `<li>${c(x)}</li>`).join("")}</ul>
    <h2>Timeline</h2>
    <table class="r-list">${r.timeline.map(t => `<tr class="${t.important ? "hot" : ""}"><td>${time(t.ts)}</td><td>${c(t.text)}</td></tr>`).join("")}</table>
    <h2>MITRE ATT&amp;CK techniques</h2>
    ${r.techniques.length ? `<table class="r-list r-tech">${r.techniques.map(t => `<tr><td>${c(t.id)}</td><td>${c(t.name)}</td><td>${c(t.evidence)}</td></tr>`).join("")}</table>` : "<p>None recognised.</p>"}
    <section><h2>Recommended defence</h2><p>${c(r.defence)}</p></section>
    <section><h2>Suggested firewall rule</h2><pre>${c(r.rule)}</pre><p class="r-note">This rule is only a suggestion. It was not applied. Check the address before you use it.</p></section>
    <p class="r-note">Severity, techniques and bot or human come from fixed rules. ${r.source === "AI" ? "Goal and summary were written by an AI model from the recorded events." : "All text comes from the rules."}</p>`;
  back = document.activeElement; title = document.title;
  document.title = `HoneyCam-report-${r.ip}-${full(r.start).slice(0, 10)}`;     // file name of the PDF
  $("report").hidden = false; document.body.classList.add("reporting");
  for (const e of document.body.children) if (e.id !== "report") e.toggleAttribute("inert", true);
  $("report").scrollTop = 0; $("rPrint").focus();
}
export function closeReport() {
  if ($("report").hidden) return;
  $("report").hidden = true; document.body.classList.remove("reporting"); document.title = title;
  for (const e of document.body.children) e.toggleAttribute("inert", e.id === "drawer" && !e.classList.contains("open"));
  (back?.isConnected ? back : $("bReport"))?.focus();
}
