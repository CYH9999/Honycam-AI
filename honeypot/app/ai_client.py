"""AI Shell client.

The honeypot has NO internet, so it never calls the LLM itself: it asks the
dashboard (internal network), and the dashboard asks the LLM provider.
Returns (text, engine, reason). text is None when the static fallback must be used.
"""
import asyncio
import logging
import os

import aiohttp

from . import config

log = logging.getLogger("ai")
AI_URL = os.environ.get("AI_URL", config.COLLECTOR_URL.rsplit("/", 1)[0] + "/ai/shell")
AI_TIMEOUT = float(os.environ.get("AI_TIMEOUT", "6"))

_http: aiohttp.ClientSession | None = None


def _key() -> str:
    try:
        with open(config.INGEST_KEY_FILE, encoding="utf-8") as f:
            return f.read().strip()
    except OSError:
        return ""


async def ask(sess, line: str):
    global _http
    if _http is None or _http.closed:
        _http = aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=AI_TIMEOUT))
    sh = sess.shell
    payload = {
        "session": sess.id,
        "command": line,
        "cwd": sh.cwd,
        "hostname": config.DEVICE_HOSTNAME,
        "model": config.DEVICE_MODEL,
        "firmware": config.DEVICE_FIRMWARE,
        "history": sess.history[-12:],
        "files": sh.file_list(),
    }
    try:
        async with _http.post(AI_URL, json=payload, headers={"X-Ingest-Token": _key()}) as r:
            if r.status != 200:
                return None, "fallback", f"dashboard answered HTTP {r.status}"
            data = await r.json()
            text = data.get("output")
            if text is None:
                return None, "fallback", data.get("reason", "")
            if text and not text.endswith("\n"):
                text += "\n"
            return text, data.get("engine", "ai"), ""
    except (aiohttp.ClientError, asyncio.TimeoutError) as e:
        log.warning("AI shell unavailable (%s): using static fallback", e.__class__.__name__)
        return None, "fallback", f"dashboard unreachable ({e.__class__.__name__})"
