"""Fake camera web interface: login page + a fake live-view panel.

Every HTTP request is logged (scanners probing /cgi-bin, /onvif, etc.).
"""
import asyncio
import html
import logging
import os
import re
import secrets
import time

from aiohttp import web

from . import config, hardware
from .reporter import emit, new_id

log = logging.getLogger("web")

WEB_DIR = os.path.join(os.path.dirname(__file__), "web")
WEB_IDLE = 8    # HTTP has no clear end: a "web session" ends 8 s after its last sign of life
KEEP_MAX = 600   # keep-alives alone hold a session this long; then the page loads again (a new, logged request)
KEEPALIVE = "/keepalive"     # sent every 3 s by the open pages /live and /cloud
MOBILE = re.compile(r"Android|iPhone|iPad|iPod|Mobile", re.I)

# one web session per IP and kind of browser (Docker gives phones and this laptop the same IP)
_web_sessions: dict[tuple[str, bool], dict] = {}   # (ip, mobile) -> {"id", "last", "alive", "started"}
_cloud_cookies: dict[str, str] = {}   # same for the fake cloud page
_sweeper: asyncio.Task | None = None
_cookies: dict[str, str] = {}         # cookie -> ip that logged in


def _load(name: str) -> str:
    with open(os.path.join(WEB_DIR, name), encoding="utf-8") as f:
        return f.read()


def _web_session(ip: str, port: int, ua: str) -> str:
    now = time.time()
    who = (ip, bool(MOBILE.search(ua)))
    s = _web_sessions.get(who)
    if not s:
        s = {"id": new_id("http"), "last": now, "started": now}
        _web_sessions[who] = s
        emit("session_start", session=s["id"], proto="http", src_ip=ip, src_port=port, client=ua)
        hardware.on_connect(s["id"], ip, "http", mobile=who[1])
    s["last"] = s["alive"] = now
    hardware.on_activity(s["id"])
    return s["id"]


def _end_session(who: tuple[str, bool], reason: str):
    s = _web_sessions.pop(who, None)
    if s:
        ip = who[0]
        emit("session_end", session=s["id"], proto="http", src_ip=ip, reason=reason,
             duration=round(s["last"] - s["started"], 1), commands=0, downloads=[])
        hardware.on_end(s["id"])


def _drop_ip(ip: str):
    """The IP was blocked: its cookies and its web session are gone."""
    for jar in (_cookies, _cloud_cookies):
        for c in [c for c, owner in jar.items() if owner == ip]:
            del jar[c]
    for mobile in (False, True):
        _end_session((ip, mobile), "blocked")


async def _sweep():
    while True:
        await asyncio.sleep(0.5)
        for who in [w for w, s in _web_sessions.items() if time.time() - s["alive"] > WEB_IDLE]:
            _end_session(who, "idle")


def _peer(request: web.Request):
    peer = request.transport.get_extra_info("peername") if request.transport else None
    return (peer[0], peer[1]) if peer else ("0.0.0.0", 0)


@web.middleware
async def log_everything(request: web.Request, handler):
    ip, port = _peer(request)
    # Keep-alive of an open page: no event, and not an activity for the block target.
    # Only the exact empty request counts, so nothing can be hidden in it.
    if request.path_qs == KEEPALIVE and request.method == "POST" and not request.can_read_body:
        if hardware.is_blocked(ip):
            if request.transport:
                request.transport.abort()
            return web.Response(status=403)
        s = _web_sessions.get((ip, bool(MOBILE.search(request.headers.get("User-Agent", "")))))
        if s and time.time() - s["last"] > KEEP_MAX:
            s = None
        if s:
            s["alive"] = time.time()
        return web.Response(status=204 if s else 410, headers={"Server": "Boa/0.94.14rc21"})
    # Read every body first (aiohttp keeps it and stops at 1 MiB): a slow request must not
    # outlive its own web session, and must not finish a login after the block.
    body = ""
    if not hardware.is_blocked(ip) and request.can_read_body:
        try:
            body = (await asyncio.wait_for(request.read(), 10))[:65536].decode("utf-8", "replace")
        except (asyncio.TimeoutError, web.HTTPRequestEntityTooLarge):
            if request.transport:
                request.transport.abort()
            return web.Response(status=400)
    if hardware.is_blocked(ip):
        hardware.refused(ip, "http")
        if request.transport:
            request.transport.abort()
        return web.Response(status=403)
    ua = request.headers.get("User-Agent", "")
    sid = _web_session(ip, port, ua)
    request["sid"], request["ip"] = sid, ip
    if request.path not in ("/login", "/cloud/login"):  # logins have their own, richer event
        emit("http_request", session=sid, proto="http", src_ip=ip, method=request.method,
             path=request.path_qs[:2000], user_agent=ua[:500], body=body[:2000])
    try:
        resp = await handler(request)
    except web.HTTPException as e:
        resp = e
    resp.headers["Server"] = "Boa/0.94.14rc21"
    return resp


def _page(name: str, **vals) -> web.Response:
    txt = _load(name)
    for k, v in vals.items():
        txt = txt.replace("{{" + k + "}}", html.escape(str(v)))
    return web.Response(text=txt, content_type="text/html")


async def index(request):
    if request.cookies.get("sid_cam") in _cookies:
        raise web.HTTPFound("/live")
    return _page("login.html", ERROR="")


async def login(request):
    data = await request.post()
    user = str(data.get("username", ""))[:200]
    pw = str(data.get("password", ""))[:200]
    ok = (user, pw) in config.ACCEPT_CREDS
    emit("login_attempt", session=request["sid"], proto="http", src_ip=request["ip"],
         username=user, password=pw, success=ok,
         client=request.headers.get("User-Agent", "")[:500])
    hardware.on_login(request["sid"], ok)
    if not ok:
        return _page("login.html", ERROR="Invalid user name or password.")
    token = secrets.token_hex(16)
    _cookies[token] = request["ip"]
    resp = web.HTTPFound("/live")
    resp.set_cookie("sid_cam", token, httponly=True)
    raise resp


async def live(request):
    if request.cookies.get("sid_cam") not in _cookies:
        raise web.HTTPFound("/")
    return _page("live.html", MODEL=config.DEVICE_MODEL, FIRMWARE=config.DEVICE_FIRMWARE,
                 MAC=config.DEVICE_MAC.upper(), HOST=config.DEVICE_HOSTNAME)


async def logout(request):
    _cookies.pop(request.cookies.get("sid_cam", ""), None)
    raise web.HTTPFound("/")


async def config_page(request):
    if request.cookies.get("sid_cam") not in _cookies:
        raise web.HTTPFound("/")
    return web.Response(text="<html><body style='font:13px Tahoma'>Loading configuration...<br>"
                             "Error: plugin not installed.</body></html>", content_type="text/html")


async def cloud(request):
    if request.cookies.get("vg_cloud") in _cloud_cookies:
        return _page("cloud_files.html", HOST=config.DEVICE_HOSTNAME)
    return _page("cloud.html", ERROR="")


async def cloud_login(request):
    data = await request.post()
    user = str(data.get("username", ""))[:200].strip()
    pw = str(data.get("password", ""))[:200].strip()
    if (user, pw) != (config.CLOUD_USER, config.CLOUD_PASS):
        emit("login_attempt", session=request["sid"], proto="http", src_ip=request["ip"], service="cloud",
             username=user, password=pw, success=False, client=request.headers.get("User-Agent", "")[:500])
        hardware.on_login(request["sid"], False)
        return _page("cloud.html", ERROR="Wrong account or password.")
    emit("honeytoken_used", session=request["sid"], proto="http", src_ip=request["ip"], username=user,
         client=request.headers.get("User-Agent", "")[:500])
    hardware.on_token_used(request["sid"], request["ip"])
    token = secrets.token_hex(16)
    _cloud_cookies[token] = request["ip"]
    resp = web.HTTPFound("/cloud")
    resp.set_cookie("vg_cloud", token, httponly=True)
    raise resp


async def not_found(request):
    return web.Response(status=404, content_type="text/html",
                        text="<HTML><HEAD><TITLE>404 Not Found</TITLE></HEAD>\n<BODY><H1>404 Not Found</H1>\n"
                             "The requested URL was not found on this server.\n</BODY></HTML>\n")


async def start():
    app = web.Application(middlewares=[log_everything], client_max_size=1024 * 1024)
    app.add_routes([
        web.get("/", index), web.get("/index.html", index),
        web.post("/login", login), web.get("/login", index),
        web.get("/live", live), web.get("/logout", logout),
        web.get("/config/{page}", config_page),
        web.get("/cloud", cloud), web.get("/cloud/login", cloud), web.post("/cloud/login", cloud_login),
        web.route("*", "/{tail:.*}", not_found),
    ])
    runner = web.AppRunner(app, access_log=None)
    await runner.setup()
    site = web.TCPSite(runner, "0.0.0.0", config.WEB_PORT)
    await site.start()
    hardware.on_block(_drop_ip)
    global _sweeper
    _sweeper = asyncio.create_task(_sweep())
    log.info("Web honeypot listening on %s", config.WEB_PORT)
    return runner
