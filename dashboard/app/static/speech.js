// Spoken alerts. Only the fixed sentences below are ever spoken: no attacker text, no addresses.
// Uses a voice that is installed on this computer, so it also works without internet.
export const SAY = {
  login: ["Warning. Attacker logged in.", 1],
  stolen: ["Stolen key used.", 3],
  blocked: ["Attacker blocked.", 2],
};
const synth = window.speechSynthesis;
let voice = null, now = null, next = null;

function findVoice() {
  const local = (synth?.getVoices() || []).filter(v => v.localService && /^en/i.test(v.lang));
  voice = local.find(v => /^en[-_]US/i.test(v.lang)) || local[0] || null;
}
if (synth) { findVoice(); synth.addEventListener?.("voiceschanged", findVoice); }

export function verdict(a) {
  const risk = { Low: "low", Medium: "medium", High: "high", Critical: "critical" }[a.severity];
  const who = { Bot: "Bot detected. ", Human: "Human attacker detected. " }[a.actor] || "";
  return risk ? [`${who}Risk ${risk}.`, 1] : null;
}

let lastText = "", lastAt = 0;
export function speak([text, rank]) {
  if (!voice) findVoice();
  if (!voice) return;                                   // no local voice: the beeps stay
  const t = performance.now();
  if (text === lastText && t - lastAt < 3000) return;   // a bot logs in three times within a second
  lastText = text; lastAt = t;
  if (now && rank < now.rank) { next = { text, rank, t }; return; }   // wait for the more important one, one place only
  next = null; now = null; synth.cancel(); start(text, rank);
}
function start(text, rank) {
  const u = new SpeechSynthesisUtterance(text), me = { u, rank };
  u.voice = voice; u.lang = voice.lang; u.rate = 1; now = me;
  u.onend = u.onerror = () => {
    if (now !== me) return;
    now = null; const n = next; next = null;
    if (n && performance.now() - n.t < 6000) start(n.text, n.rank);
  };
  setTimeout(() => { if (now === me) synth.speak(u); }, 60);          // Chrome drops speech started right after cancel()
}
export function silence() { now = next = null; synth?.cancel(); }
