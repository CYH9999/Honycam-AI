"""Fake camera web interface: login page + a fake live-view panel.

Every HTTP request is logged (scanners probing /cgi-bin, /onvif, etc.).
"""
import html
import logging
import os
import secrets
import time

from aiohttp import web

from . import config
from .reporter import emit, new_id

log = logging.getLogger("web")

WEB_DIR = os.path.join(os.path.dirname(__file__), "web")
WEB_IDLE = 900  # a "web session" = requests from one IP with < 15 min gap

_web_sessions: dict[str, dict] = {}   # ip -> {"id", "last"}
_cookies: dict[str, str] = {}         # cookie -> username


def _load(name: str) -> str:
    with open(os.path.join(WEB_DIR, name), encoding="utf-8") as f:
        return f.read()


def _web_session(ip: str, port: int, ua: str) -> str:
    now = time.time()
    s = _web_sessions.get(ip)
    if not s or now - s["last"] > WEB_IDLE:
        s = {"id": new_id("http"), "last": now}
        _web_sessions[ip] = s
        emit("session_start", session=s["id"], proto="http", src_ip=ip, src_port=port, client=ua)
    s["last"] = now
    return s["id"]


def _peer(request: web.Request):
    peer = request.transport.get_extra_info("peername") if request.transport else None
    return (peer[0], peer[1]) if peer else ("0.0.0.0", 0)


@web.middleware
async def log_everything(request: web.Request, handler):
    ip, port = _peer(request)
    ua = request.headers.get("User-Agent", "")
    sid = _web_session(ip, port, ua)
    request["sid"], request["ip"] = sid, ip
    body = ""
    if request.can_read_body and request.content_length and request.content_length < 65536:
        body = (await request.read()).decode("utf-8", "replace")
    if request.path != "/login":  # login has its own, richer event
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
    if not ok:
        return _page("login.html", ERROR="Invalid user name or password.")
    token = secrets.token_hex(16)
    _cookies[token] = user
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
        web.route("*", "/{tail:.*}", not_found),
    ])
    runner = web.AppRunner(app, access_log=None)
    await runner.setup()
    site = web.TCPSite(runner, "0.0.0.0", config.WEB_PORT)
    await site.start()
    log.info("Web honeypot listening on %s", config.WEB_PORT)
    return runner
