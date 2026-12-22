"""Commands from the dashboard to the device.

The honeypot opens no inbound port for this: it long-polls GET /control on the
dashboard (internal network, same token as the event stream).
"""
import asyncio
import logging

import aiohttp

from . import config, hardware
from .reporter import read_key

log = logging.getLogger("control")
URL = config.COLLECTOR_URL.rsplit("/", 1)[0] + "/control"


async def _run(cmd: dict):
    name = cmd.get("cmd")
    if name == "press_button":
        await hardware.press_button()
    elif name == "unblock_all":
        hardware.unblock_all()
    elif name == "reset":
        hardware.forget()
        hardware.unblock_all()
    elif name == "verdict":
        hardware.set_verdict(str(cmd.get("ip", "")), str(cmd.get("text", "")))
    else:
        log.warning("unknown control command ignored")


async def loop():
    key = await read_key()
    async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=40)) as http:
        while True:
            try:
                async with http.get(URL, headers={"X-Ingest-Token": key}) as r:
                    if r.status == 200:
                        for cmd in (await r.json()).get("commands", []):
                            try:
                                await _run(cmd)
                            except Exception:
                                log.exception("control command failed")
                        continue
                    if r.status == 401:
                        key = await read_key()
            except (aiohttp.ClientError, asyncio.TimeoutError, ValueError):
                pass
            await asyncio.sleep(1)
