"""HoneyCam AI dashboard: receives events from the honeypot, stores them,
pushes them live to the browser (WebSocket) and sends Telegram alerts."""
import asyncio
import hmac
import ipaddress
import logging
import os
import secrets
import time

from aiohttp import web, WSMsgType

from .ai_shell import AIShell
from .analyst import SEVERITIES, Analyst, oled_text
from .control import Control
from .db import DB, DOWNLOAD_WORDS
from .llm import LLM
from .report import build_report
from .telegram import Telegram, esc, fmt_time

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(name)s] %(message)s")
log = logging.getLogger("dashboard")

DATA = os.environ.get("DATA_DIR", "/data")
KEY_FILE = os.environ.get("INGEST_KEY_FILE", "/keys/ingest.key")
STATIC = os.path.join(os.path.dirname(__file__), "static")
OWN_HOSTS = {"127.0.0.1:5000", "localhost:5000"}
SENSOR_IP = os.environ.get("SENSOR_IP", "")
SENSOR_PATHS = {"/ingest", "/ai/shell", "/control"}
NEW_IP_WINDOW = 600      # alert again for the same IP only after 10 min of silence
BRUTE_THRESHOLD = 5      # failed logins from one IP in 10 min -> brute-force alert


def ensure_key() -> str:
    os.makedirs(os.path.dirname(KEY_FILE), exist_ok=True)
    if os.path.exists(KEY_FILE):
        with open(KEY_FILE, encoding="utf-8") as f:
            k = f.read().strip()
        if k:
            return k
    k = secrets.token_urlsafe(32)
    with open(KEY_FILE, "w", encoding="utf-8") as f:
        f.write(k)
    return k


class Hub:
    def __init__(self):
        os.makedirs(DATA, exist_ok=True)
        self.db = DB(os.path.join(DATA, "honeycam.db"))
        self.key = ensure_key()
        self.clients: set[web.WebSocketResponse] = set()
        self.tg = Telegram(os.environ.get("TELEGRAM_BOT_TOKEN", ""),
                           os.environ.get("TELEGRAM_CHAT_ID", ""),
                           os.path.join(DATA, "telegram_chat_id"),
                           enabled=os.environ.get("TELEGRAM_ENABLED", "0") == "1")
        self.llm = LLM()
        self.ai_shell = AIShell(self.llm)
        self.control = Control()
        self.analyst = Analyst(self.db, self.verdict)
        self.reported: dict[str, tuple[str, int]] = {}   # ip -> (visit, severity) already sent to Telegram
        self.last_heartbeat = 0.0
        self.status = self.db.last_of("sensor_status") or {}   # refreshed by every heartbeat
        self.gpio: dict | None = None                          # latest pin state, memory only
        self.brute_alerted: dict[str, float] = {}

    # ---------------------------------------------------------------- live push
    async def broadcast(self, msg: dict):
        dead = []
        for ws in self.clients:
            try:
                await ws.send_json(msg)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.clients.discard(ws)

    def sensor_info(self) -> dict:
        st = self.status
        hb = max(self.last_heartbeat, self.db.last_ts())
        return {"online": time.time() - hb < 35, "last_seen": hb,
                "egress_blocked": st.get("egress_blocked"), "egress_firewall": st.get("egress_firewall"),
                "device": st.get("device"), "ports": st.get("ports")}

    def snapshot(self) -> dict:
        return {"kind": "snapshot", "sessions": self.db.sessions(), "stats": self.db.stats(),
                "events": self.db.recent_events(), "gpio": self.gpio, "sensor": self.sensor_info(),
                "telegram": self.tg.status(), "ai": self.llm.status(), "now": time.time()}

    # ---------------------------------------------------------------- alerts
    def alerts_for(self, ev: dict, sess: dict | None):
        t, ip, proto = ev.get("type"), ev.get("src_ip"), (ev.get("proto") or "").upper()
        ts = ev.get("ts", time.time())
        if t == "session_start":
            if not self.db.seen_ip_since(ip, ts - NEW_IP_WINDOW, ev.get("session")):
                self.tg.alert(f"🔌 <b>New connection</b>\n{proto} from <code>{esc(ip)}</code> at {fmt_time(ts)}")
                return "new_ip"
        elif t == "login_attempt":
            if ev.get("success"):
                self.tg.alert(f"🚨 <b>ATTACKER LOGGED IN</b>\n{proto} · <code>{esc(ip)}</code>\n"
                              f"user: <code>{esc(ev.get('username'))}</code>  pass: <code>{esc(ev.get('password'))}</code>")
                return "login_success"
            n = self.db.failed_attempts_ip(ip, ts - 600)
            if n >= BRUTE_THRESHOLD and ts - self.brute_alerted.get(ip, 0) > 600:
                self.brute_alerted[ip] = ts
                self.tg.alert(f"⚠️ <b>Brute-force</b>: {n} failed logins from <code>{esc(ip)}</code> in 10 min")
                return "brute_force"
        elif t == "command":
            cmd = ev.get("command", "")
            if any(w in cmd + " " for w in DOWNLOAD_WORDS):
                self.tg.alert(f"📥 <b>Malware download attempt</b> from <code>{esc(ip)}</code>\n<code>{esc(cmd[:300])}</code>")
                return "download"
        elif t == "honeytoken_read":
            self.tg.alert(f"🪤 <b>Honeytoken read</b>\n<code>{esc(ip)}</code> opened the fake cloud password file")
            return "honeytoken_read"
        elif t == "honeytoken_used":
            by = ev.get("read_by")
            self.tg.alert(f"🔴 <b>CRITICAL: STOLEN KEY USED</b>\nUsed from: <code>{esc(ip)}</code>\n"
                          f"Read by: {f'<code>{esc(by)}</code>' if by else 'unknown'}\n"
                          f"account: <code>{esc(ev.get('username'))}</code>")
            return "honeytoken_used"
        elif t == "ip_blocked":
            self.tg.alert(f"⛔ <b>Attacker blocked</b>\n<code>{esc(ip)}</code> · "
                          f"{int(ev.get('closed_sessions') or 0)} open session(s) closed")
            return "blocked"
        elif t == "session_end" and sess and sess.get("commands"):
            cmds = [e.get("command", "") for e in self.db.session_events(ev["session"]) if e.get("type") == "command"]
            lines = "\n".join(esc(c[:80]) for c in cmds[:8])
            more = f"\n… +{len(cmds) - 8} more" if len(cmds) > 8 else ""
            self.tg.alert(f"📋 <b>Session ended</b> · {proto} · <code>{esc(ip)}</code>\n"
                          f"{sess['commands']} commands in {ev.get('duration', 0)}s\n<pre>{lines}{more}</pre>")
        return None

    async def verdict(self, ip: str, sids: list[str], a: dict, final: bool):
        """New result of the analyst: store it, show it, put it on the device display."""
        self.db.save_analysis(sids, a)
        self.control.send("verdict", ip=ip, text=oled_text(a))
        await self.broadcast({"kind": "analysis", "ip": ip, "sessions": sids, "analysis": a})
        rank = SEVERITIES.index(a["severity"])
        old = self.reported.get(ip)
        # one Telegram message per visit; a second one only if the severity went up
        if final and (old is None or old[0] != sids[0] or rank > old[1]):
            self.reported[ip] = (sids[0], rank)
            techs = "\n".join(f"<code>{esc(t['id'])}</code> {esc(t['name'])}" for t in a["techniques"])
            text = f"\n{esc(a['summary'])}" if a["summary"] else ""
            self.tg.alert(f"🧠 <b>Verdict: {esc(a['actor'])}, {esc(a['severity'])}</b>\n<code>{esc(ip)}</code>\n"
                          f"Goal: {esc(a['goal'])}{text}\n{techs}\nDefence: {esc(a['defence'])}\n"
                          f"<i>Text: {esc(a['source'])}</i>")

    async def set_gpio(self, state):
        if isinstance(state, dict) and state != self.gpio:
            self.gpio = state
            await self.broadcast({"kind": "gpio", "gpio": state})

    async def reset(self):
        """Clear the demo data. The Telegram chat, the keys and the sensor status stay."""
        self.db.clear()
        self.ai_shell.reset()
        self.brute_alerted.clear()
        self.analyst.reset()
        self.reported.clear()
        self.control.send("reset")
        await self.broadcast(self.snapshot())

    # ---------------------------------------------------------------- ingest
    async def ingest(self, events: list[dict]):
        for ev in events:
            if not isinstance(ev, dict) or "type" not in ev:
                continue
            self.last_heartbeat = time.time()
            if ev["type"] == "gpio":
                await self.set_gpio(ev.get("state"))
                continue
            if ev["type"] == "heartbeat":
                if isinstance(ev.get("status"), dict):
                    self.status = ev["status"]
                await self.set_gpio(ev.get("gpio"))
                await self.broadcast({"kind": "sensor", "sensor": self.sensor_info()})
                continue
            if ev["type"] == "honeytoken_used":       # who stole it?
                ev["read_by"] = self.db.token_readers()
            sess = self.db.add_event(ev)
            alarm = self.alerts_for(ev, sess)
            if ev["type"] == "sensor_status":
                self.status = ev
            await self.broadcast({"kind": "event", "event": ev, "session": sess, "alarm": alarm,
                                  "stats": self.db.stats(), "sensor": self.sensor_info(),
                                  "telegram": self.tg.status(), "ai": self.llm.status()})
            self.analyst.on_event(ev, sess)


hub: Hub | None = None


async def h_ingest(request: web.Request):
    token = request.headers.get("X-Ingest-Token", "")
    if not hmac.compare_digest(token, hub.key):
        return web.json_response({"ok": False}, status=401)
    body = await request.json()
    await hub.ingest(body.get("events", []))
    return web.json_response({"ok": True})


async def h_ai_shell(request: web.Request):
    """Called by the honeypot for commands its static shell does not know."""
    if not hmac.compare_digest(request.headers.get("X-Ingest-Token", ""), hub.key):
        return web.json_response({"ok": False}, status=401)
    res = await hub.ai_shell.answer(await request.json())
    return web.json_response(res)


async def h_control(request: web.Request):
    """Long poll of the honeypot: answers at once when there is a command."""
    if not hmac.compare_digest(request.headers.get("X-Ingest-Token", ""), hub.key):
        return web.json_response({"ok": False}, status=401)
    return web.json_response({"commands": await hub.control.wait()})


def own_origin(request: web.Request) -> bool:
    """True only for the dashboard page itself. Stops other websites (CSRF, DNS rebinding)."""
    host = request.headers.get("Host", "")
    return host in OWN_HOSTS and request.headers.get("Origin") == f"http://{host}"


async def h_action(request: web.Request):
    if not own_origin(request):
        return web.json_response({"ok": False, "error": "wrong origin"}, status=403)
    action = request.match_info["action"]
    if action == "reset":
        await hub.reset()
    elif not hub.control.connected:
        return web.json_response({"ok": False, "error": "the honeypot is not connected"}, status=503)
    else:
        hub.control.send({"block": "press_button", "unblock": "unblock_all"}[action])
    return web.json_response({"ok": True})


async def h_ws(request: web.Request):
    if not own_origin(request):
        return web.Response(status=403)
    ws = web.WebSocketResponse(heartbeat=20)
    await ws.prepare(request)
    hub.clients.add(ws)
    await ws.send_json(hub.snapshot())
    try:
        async for msg in ws:
            if msg.type == WSMsgType.TEXT and msg.data == "snapshot":
                await ws.send_json(hub.snapshot())
    finally:
        hub.clients.discard(ws)
    return ws


async def h_session(request: web.Request):
    sid = request.match_info["sid"]
    return web.json_response({"session": hub.db.session(sid), "events": hub.db.session_events(sid)})


async def h_health(request: web.Request):
    return web.json_response({"sensor": hub.sensor_info(), "ai": hub.llm.status(), "telegram": hub.tg.status(),
                              "board": hub.gpio is not None, "control": hub.control.connected})


async def h_attacker(request: web.Request):
    return web.json_response({"events": hub.db.attacker_events(request.match_info["ip"])})


@web.middleware
async def access_limits(request: web.Request, handler):
    """The honeypot is the exposed machine: even if it were taken over, it must not
    read the dashboard or use the operator buttons."""
    if SENSOR_IP and request.remote == SENSOR_IP and request.path not in SENSOR_PATHS:
        return web.Response(status=403)
    # a foreign website that points its own name at 127.0.0.1 (DNS rebinding) must not read events
    if request.path not in SENSOR_PATHS and request.headers.get("Host") not in OWN_HOSTS:
        return web.Response(status=403)
    return await handler(request)


async def h_report(request: web.Request):
    """Incident report of one attacker: the visit that contains ?session=, or the last one."""
    try:
        ip = str(ipaddress.ip_address(request.match_info["ip"]))
    except ValueError:
        return web.json_response({"error": "not an IP address"}, status=400)
    sessions = hub.db.visit(ip, sid=request.query.get("session"))
    if not sessions:
        return web.json_response({"error": "no recorded sessions"}, status=404)
    return web.json_response(build_report(hub.db, ip, sessions))


async def h_index(request):
    """The page, with a strict policy: only our own files may run, nothing from outside.
    Attacker text is escaped in the page; this is the second safety net."""
    with open(os.path.join(STATIC, "index.html"), encoding="utf-8") as f:
        page = f.read()
    nonce = secrets.token_urlsafe(16)
    resp = web.Response(text=page.replace("{{NONCE}}", nonce), content_type="text/html")
    resp.headers["Content-Security-Policy"] = (
        f"default-src 'none'; script-src 'self' 'nonce-{nonce}'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data: blob:; connect-src 'self' ws://127.0.0.1:5000 ws://localhost:5000; "
        "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
    return resp


async def no_stale_files(request, response):
    response.headers["Cache-Control"] = "no-cache"
    response.headers["X-Content-Type-Options"] = "nosniff"


async def status_loop():
    """Push sensor/Telegram status every 15 s (so 'offline' shows even with no events)."""
    n = 0
    while True:
        await asyncio.sleep(15)
        n += 1
        if n % 3 == 0 and hub.llm.status()["state"] == "error":
            await hub.llm.selftest()             # the internet may be back
        await hub.broadcast({"kind": "sensor", "sensor": hub.sensor_info(), "telegram": hub.tg.status(),
                             "ai": hub.llm.status()})


async def on_startup(app):
    app["tg"] = asyncio.create_task(hub.tg.run())
    app["st"] = asyncio.create_task(status_loop())
    app["llm_test"] = asyncio.create_task(hub.llm.selftest())


def make_app():
    global hub
    hub = Hub()
    app = web.Application(middlewares=[access_limits], client_max_size=4 * 1024 * 1024)
    app.add_routes([
        web.post("/ingest", h_ingest),
        web.post("/ai/shell", h_ai_shell),
        web.get("/control", h_control),
        web.post("/api/{action:block|unblock|reset}", h_action),
        web.get("/ws", h_ws),
        web.get("/api/session/{sid}", h_session),
        web.get("/api/attacker/{ip}", h_attacker),
        web.get("/api/health", h_health),
        web.get("/api/report/{ip}", h_report),
        web.get("/", h_index),
        web.static("/static", STATIC),
    ])
    app.on_startup.append(on_startup)
    app.on_response_prepare.append(no_stale_files)
    return app


if __name__ == "__main__":
    web.run_app(make_app(), host="0.0.0.0", port=int(os.environ.get("PORT", "5000")), access_log=None)
