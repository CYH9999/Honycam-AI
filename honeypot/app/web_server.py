"""Fake camera web interface: login page + a fake live-view panel.

Every HTTP request is logged (scanners probing /cgi-bin, /onvif, etc.).
"""
import asyncio
import html
import logging
import os
import secrets
import time

from aiohttp import web

from . import config, hardware
from .reporter import emit, new_id

log = logging.getLogger("web")

WEB_DIR = os.path.join(os.path.dirname(__file__), "web")
WEB_IDLE = 30   # HTTP has no clear end: a "web session" ends after 30 s without a request

_web_sessions: dict[str, dict] = {}   # ip -> {"id", "last", "started"}
_cloud_cookies: dict[str, str] = {}   # same for the fake cloud page
_sweeper: asyncio.Task | None = None
_cookies: dict[str, str] = {}         # cookie -> ip that logged in


def _load(name: str) -> str:
    with open(os.path.join(WEB_DIR, name), encoding="utf-8") as f:
        return f.read()


def _web_session(ip: str, port: int, ua: str) -> str:
    now = time.time()
    s = _web_sessions.get(ip)
    if not s:
        s = {"id": new_id("http"), "last": now, "started": now}
        _web_sessions[ip] = s
        emit("session_start", session=s["id"], proto="http", src_ip=ip, src_port=port, client=ua)
        hardware.on_connect(s["id"], ip, "http")
    s["last"] = now
    hardware.on_activity(s["id"])
    return s["id"]


def _end_session(ip: str, reason: str):
    s = _web_sessions.pop(ip, None)
    if s:
        emit("session_end", session=s["id"], proto="http", src_ip=ip, reason=reason,
             duration=round(s["last"] - s["started"], 1), commands=0, downloads=[])
        hardware.on_end(s["id"])


def _drop_ip(ip: str):
    """The IP was blocked: its cookies and its web session are gone."""
    for jar in (_cookies, _cloud_cookies):
        for c in [c for c, owner in jar.items() if owner == ip]:
            del jar[c]
    _end_session(ip, "blocked")


async def _sweep():
    while True:
        await asyncio.sleep(5)
        for ip in [ip for ip, s in _web_sessions.items() if time.time() - s["last"] > WEB_IDLE]:
            _end_session(ip, "idle")


def _peer(request: web.Request):
    peer = request.transport.get_extra_info("peername") if request.transport else None
    return (peer[0], peer[1]) if peer else ("0.0.0.0", 0)


@web.middleware
async def log_everything(request: web.Request, handler):
    ip, port = _peer(request)
    if hardware.is_blocked(ip):
        hardware.refused(ip, "http")
        if request.transport:
            request.transport.abort()
        return web.Response(status=403)
    ua = request.headers.get("User-Agent", "")
    sid = _web_session(ip, port, ua)
    request["sid"], request["ip"] = sid, ip
    body = ""
    if request.can_read_body and request.content_length and request.content_length < 65536:
        body = (await request.read()).decode("utf-8", "replace")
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
