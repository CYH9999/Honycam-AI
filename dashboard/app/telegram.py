"""Telegram alerts. Optional and OFF by default: set TELEGRAM_ENABLED=1 to use them.

Setup is automatic: put TELEGRAM_BOT_TOKEN in .env, start the stack, then send any
message to your bot. The first chat that writes to it is saved as the alert chat.
"""
import asyncio
import html
import logging
import os
import time

import aiohttp

log = logging.getLogger("telegram")
API = "https://api.telegram.org/bot{token}/{method}"


class Telegram:
    def __init__(self, token: str, chat_id: str, chat_file: str, enabled: bool = False):
        self.enabled = enabled
        self.token = (token or "").strip() if enabled else ""
        self.chat_file = chat_file
        self.chat_id = (chat_id or "").strip() or self._load_chat()
        self.queue: "asyncio.Queue[str]" = asyncio.Queue(maxsize=500)
        self.last_error = ""
        self.offline = False
        self.checked = False   # True after the first real answer from Telegram
        self.pending = None   # message being retried
        self.sent = 0

    # status shown on the dashboard
    def status(self) -> dict:
        if not self.enabled:
            state = "disabled"
        elif not self.token:
            state = "not_configured"
        elif self.offline:
            state = "offline"          # api.telegram.org unreachable (e.g. VPN off)
        elif not self.chat_id:
            state = "waiting_for_chat"
        elif self.last_error:
            state = "error"
        elif not self.checked:
            state = "checking"         # never say "on" before Telegram really answered
        else:
            state = "ok"
        return {"state": state, "sent": self.sent, "error": self.last_error,
                "queued": self.queue.qsize() + (1 if self.pending else 0)}

    def _load_chat(self) -> str:
        try:
            with open(self.chat_file, encoding="utf-8") as f:
                return f.read().strip()
        except OSError:
            return ""

    def alert(self, text: str):
        if self.token:
            try:
                self.queue.put_nowait(text)
            except asyncio.QueueFull:
                pass

    async def _call(self, http, method, **payload):
        async with http.post(API.format(token=self.token, method=method), json=payload) as r:
            data = await r.json(content_type=None)
            if not data.get("ok"):
                raise RuntimeError(data.get("description", f"HTTP {r.status}"))
            self.checked = True
            return data["result"]

    async def run(self):
        if not self.token:
            if self.enabled:
                log.info("TELEGRAM_BOT_TOKEN not set: no Telegram alerts")
            return
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=40)) as http:
            # 1) find the chat id (first person who messages the bot)
            offset = None
            while not self.chat_id:
                try:
                    ups = await self._call(http, "getUpdates", timeout=25, offset=offset)
                    self.last_error = ""
                    for u in ups:
                        offset = u["update_id"] + 1
                        msg = u.get("message") or u.get("edited_message")
                        if msg and msg.get("chat"):
                            self.chat_id = str(msg["chat"]["id"])
                            os.makedirs(os.path.dirname(self.chat_file), exist_ok=True)
                            with open(self.chat_file, "w", encoding="utf-8") as f:
                                f.write(self.chat_id)
                            log.info("Telegram linked to chat %s", self.chat_id)
                            await self._call(http, "sendMessage", chat_id=self.chat_id,
                                             text="✅ HoneyCam AI is linked. Attack alerts will arrive here.")
                            break
                except (aiohttp.ClientError, asyncio.TimeoutError, OSError) as e:
                    self.offline = True
                    self.last_error = f"cannot reach Telegram ({e.__class__.__name__})"
                    await asyncio.sleep(5)
                    continue
                except Exception as e:
                    self.last_error = str(e)[:200]
                    log.warning("Telegram getUpdates failed: %s", e)
                    await asyncio.sleep(5)
                self.offline = False
            # 2) send queued alerts, max ~1 per second.
            #    If Telegram can't be reached (VPN off), the message waits and is
            #    retried until the connection is back: no alert is lost.
            backoff, first = 2, True
            while True:
                try:
                    if self.pending is None:
                        try:
                            self.pending = await asyncio.wait_for(self.queue.get(), 1 if first else 45)
                        except asyncio.TimeoutError:      # nothing to send: check that Telegram answers
                            first = False
                            await self._call(http, "getMe")
                            self.offline, self.last_error, backoff = False, "", 2
                            continue
                    await self._call(http, "sendMessage", chat_id=self.chat_id, text=self.pending,
                                     parse_mode="HTML", disable_web_page_preview=True)
                    self.sent += 1
                    self.pending = None
                    self.offline, self.last_error, backoff = False, "", 2
                    await asyncio.sleep(1.1)
                except (aiohttp.ClientError, asyncio.TimeoutError, OSError) as e:
                    self.offline = True
                    self.last_error = f"cannot reach Telegram ({e.__class__.__name__})"
                    log.warning("Telegram unreachable, retry in %ss", backoff)
                    await asyncio.sleep(backoff)
                    backoff = min(backoff * 2, 60)
                except Exception as e:  # Telegram answered with an error: skip this message
                    self.last_error = str(e)[:200]
                    log.warning("Telegram rejected message: %s", e)
                    self.pending = None
                    await asyncio.sleep(2)

def esc(x) -> str:
    return html.escape(str(x if x is not None else ""))


def fmt_time(ts: float) -> str:
    return time.strftime("%H:%M:%S", time.localtime(ts))
