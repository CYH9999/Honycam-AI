// Simple SVG board, used only when WebGL is not available. Same live state, same functions.
import { PARTS } from "./parts.js";

const NS = "http://www.w3.org/2000/svg";
const COLORS = { login: "#ffb347", command: "#5aa9ff", http: "#e8edf2", refused: "#ff4a3d", alarm: "#ff4a3d" };

export function createView(host, { onBlock, onHover }) {
  host.insertAdjacentHTML("beforeend", `
  <svg class="board2d" viewBox="0 0 900 640" role="img" aria-label="Virtual Raspberry Pi with live LEDs, buzzer, display and block button">
    <g data-part="attacker"><rect id="v2scr" x="30" y="230" width="190" height="125" rx="8" fill="#0c0f12" stroke="#59636d" stroke-width="6"/>
      <text x="125" y="280" class="b" fill="#e9edf1">ATTACKER</text><text id="v2ip" x="125" y="315" class="m" fill="#7d8791">not connected</text>
      <rect id="v2base" x="15" y="358" width="220" height="14" rx="6" fill="#3a3e43"/></g>
    <path id="v2cable" d="M235 365 C 290 365 270 170 350 170" fill="none" stroke="#59636d" stroke-width="8"/>
    <g data-part="board"><rect x="350" y="40" width="500" height="250" rx="16" fill="#17643a"/>
      <text x="610" y="105" class="b" fill="#e9f1e9">Virtual Raspberry Pi</text>
      <rect x="560" y="130" width="90" height="90" rx="6" fill="#c4c7ca"/><rect x="670" y="135" width="70" height="80" rx="4" fill="#202225"/></g>
    <rect data-part="ethernet" x="342" y="130" width="100" height="80" rx="4" fill="#b4b8bc"/>
    <rect data-part="header" x="470" y="258" width="360" height="24" fill="#17181a"/>
    <circle id="v2shield" cx="350" cy="170" r="62" fill="#e4473a" fill-opacity=".3" stroke="#ff6156" stroke-width="4" visibility="hidden"/>
    <g fill="none" stroke-width="5" id="v2wires"></g>
    <rect data-part="breadboard" x="260" y="370" width="610" height="230" rx="10" fill="#e9e7e0"/>
    <g data-part="button" id="v2btn" style="cursor:pointer"><rect x="285" y="420" width="110" height="110" rx="12" fill="#17181a"/><circle id="v2cap" cx="340" cy="475" r="42" fill="#c9251c"/></g>
    <text x="340" y="565" class="s" fill="#b3261e">Block attacker</text>
    <g data-part="buzzer"><circle cx="450" cy="475" r="34" fill="#1b1c1e"/><circle cx="450" cy="475" r="6" fill="#000"/><circle id="v2ring" cx="450" cy="475" r="46" fill="none" stroke="#c98b1e" stroke-width="5" visibility="hidden"/></g>
    <g data-part="red"><circle id="v2p22" cx="515" cy="475" r="20"/></g><g data-part="amber"><circle id="v2p27" cx="565" cy="475" r="20"/></g><g data-part="green"><circle id="v2p17" cx="615" cy="475" r="20"/></g>
    <g data-part="oled"><rect x="655" y="410" width="200" height="130" rx="8" fill="#1b3b66"/><rect x="663" y="418" width="184" height="114" fill="#020406"/>
      ${[0, 1, 2, 3].map(i => `<text id="v2o${i}" x="755" y="${440 + i * 26}" class="m" fill="${i ? "#d6ecff" : "#ffd977"}"></text>`).join("")}</g>
    <circle id="v2pulse" r="9" visibility="hidden"/>
  </svg>`);
  const $ = id => host.querySelector("#" + id), svg = host.querySelector("svg.board2d"), cable = $("v2cable"); let len = cable.getTotalLength();
  const pinX = n => 482 + (19 - Math.floor((n - 1) / 2)) * 17.7;
  for (const [n, x, y, c] of [[22, 355, 420, "#3f78c9"], [18, 455, 441, "#8a8f95"], [15, 515, 455, "#c7342b"], [13, 565, 455, "#e08a1e"], [11, 615, 455, "#2f9e4f"], [6, 690, 410, "#222428"], [5, 725, 410, "#e9ecef"], [3, 755, 410, "#e3c23a"], [1, 790, 410, "#d23b30"]]) {
    const p = document.createElementNS(NS, "path"); p.setAttribute("d", `M${pinX(n)} 276 C ${pinX(n)} 340 ${x} 340 ${x} ${y}`); p.setAttribute("stroke", c); $("v2wires").appendChild(p);
  }
  svg.addEventListener("pointermove", e => { const p = e.target.closest("[data-part]")?.dataset.part, r = host.getBoundingClientRect(); onHover(p && PARTS[p] ? p : null, e.clientX - r.left, e.clientY - r.top); });
  svg.addEventListener("pointerleave", () => onHover(null));
  $("v2btn").addEventListener("click", onBlock);

  const on = { 22: "#ff3226", 27: "#ffa21f", 17: "#35d05a" }, off = { 22: "#5d1f1b", 27: "#6b4a18", 17: "#1d5a2c" };
  let shieldTimer = 0, busy = false;
  return {
    setState(s) {
      const p = s?.pins || {};
      for (const pin in on) { const c = $("v2p" + pin); c.setAttribute("fill", p[pin] ? on[pin] : off[pin]); c.setAttribute("stroke", p[pin] ? on[pin] : "none"); c.setAttribute("stroke-width", 10); c.setAttribute("stroke-opacity", .35); }
      $("v2ring").setAttribute("visibility", p[24] ? "visible" : "hidden");
      $("v2cap").setAttribute("r", p[25] === 0 ? 34 : 42);
      for (let i = 0; i < 4; i++) { const t = $("v2o" + i), v = s?.display?.[i] || ""; t.textContent = v; if (v.length > 16) { t.setAttribute("textLength", 176); t.setAttribute("lengthAdjust", "spacingAndGlyphs"); } else t.removeAttribute("textLength"); }
    },
    setAttacker(a) { $("v2ip").textContent = a ? a.ip : "not connected"; $("v2ip").setAttribute("fill", a?.blocked ? "#ff6156" : a ? "#ffb347" : "#7d8791");
      const phone = !!a?.mobile;      // a mobile browser: portrait phone and a dashed wireless link
      for (const [k, v] of Object.entries(phone ? { x: 55, y: 175, width: 140, height: 240, rx: 18 } : { x: 30, y: 230, width: 190, height: 125, rx: 8 })) $("v2scr").setAttribute(k, v);
      $("v2base").setAttribute("visibility", phone ? "hidden" : "visible"); cable.setAttribute("d", phone ? "M195 215 C 250 150 290 170 350 170" : "M235 365 C 290 365 270 170 350 170"); len = cable.getTotalLength();
      cable.setAttribute("stroke-dasharray", phone ? "14 12" : "none"); cable.setAttribute("stroke", phone ? "#7cc0ff" : "#59636d"); },
    pulse(kind) {
      if (busy) return; busy = true;
      const c = $("v2pulse"), t0 = performance.now(), end = kind === "refused" ? .85 : 1; c.setAttribute("fill", COLORS[kind]); c.setAttribute("visibility", "visible");
      const step = now => { const k = Math.min(1, (now - t0) / 600), p = cable.getPointAtLength(len * Math.min(k, end)); c.setAttribute("cx", p.x); c.setAttribute("cy", p.y); if (k < 1) requestAnimationFrame(step); else { c.setAttribute("visibility", "hidden"); busy = false; } };
      requestAnimationFrame(step);
    },
    shield() { $("v2shield").setAttribute("visibility", "visible"); clearTimeout(shieldTimer); shieldTimer = setTimeout(() => $("v2shield").setAttribute("visibility", "hidden"), 3000); },
    resetView() {}, stats: { fps: 0, level: 0 },
  };
}
