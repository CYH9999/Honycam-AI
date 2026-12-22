"""Health check for demo.cmd: docker compose exec dashboard python -m app.health"""
import json
import sys
import urllib.request

req = urllib.request.Request("http://127.0.0.1:5000/api/health", headers={"Host": "127.0.0.1:5000"})
try:
    h = json.load(urllib.request.urlopen(req, timeout=5))
except OSError as e:
    print(f"  [FAIL] Dashboard          does not answer ({e})")
    sys.exit(1)

s, ai, tg = h["sensor"], h["ai"], h["telegram"]
AI = {"ok": "on", "off": "switched off, static replies", "no_key": "no key, static replies",
      "error": "free quota used up for this minute" if "429" in ai["error"] else "not reachable, static replies"}
TG = {"ok": "on", "checking": "checking, try again in a few seconds", "not_configured": "no token in .env", "waiting_for_chat": "send any message to your bot",
      "offline": "not reachable (internet or VPN), alerts wait", "error": "error: " + tg["error"]}
rows = [
    ("OK" if s["online"] else "FAIL", "Sensor", "online" if s["online"] else "offline"),
    ("OK" if h["board"] and h["control"] else "FAIL", "Virtual board", "connected" if h["control"] else "not connected"),
    ("OK" if s["egress_blocked"] else "FAIL", "Honeypot internet", "blocked" if s["egress_blocked"] else "OPEN"),
    ("OK" if ai["state"] == "ok" else "WARN", "AI", AI[ai["state"]]),
]
if tg["state"] != "disabled":              # optional feature, off by default
    rows.append(("OK" if tg["state"] == "ok" else "WARN", "Telegram",
                 TG[tg["state"]] + (f", {tg['queued']} waiting" if tg["queued"] else "")))
for state, name, text in rows:
    print(f"  [{state:^4}] {name:<18} {text}")
sys.exit(any(r[0] == "FAIL" for r in rows))
