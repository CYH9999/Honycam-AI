"""HoneyCam AI sensor: starts the fake SSH, Telnet and web services."""
import asyncio
import logging
import socket

from . import config, control, hardware, reporter, ssh_server, telnet_server, web_server

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(name)s] %(message)s")
log = logging.getLogger("main")


def egress_blocked() -> bool:
    """Real check: try to reach the internet. It must FAIL if the firewall works."""
    try:
        socket.create_connection(("1.1.1.1", 443), timeout=3).close()
        return False
    except OSError:
        return True


def status(blocked: bool) -> dict:
    return {"device": config.DEVICE_MODEL, "hostname": config.DEVICE_HOSTNAME,
            "ports": {"ssh": config.SSH_PORT, "telnet": config.TELNET_PORT, "http": config.WEB_PORT},
            "egress_firewall": config.EGRESS_FIREWALL, "egress_blocked": blocked}


async def heartbeat(blocked: bool):
    """Every 10 s: sensor status + full pin state, so a restarted or reset dashboard
    is correct again by itself. The egress check is repeated for real every minute."""
    n = 0
    while True:
        await asyncio.sleep(10)
        n += 1
        if n % 6 == 0:
            blocked = await asyncio.to_thread(egress_blocked)
        reporter.emit("heartbeat", status=status(blocked), gpio=hardware.state())


async def main():
    blocked = await asyncio.to_thread(egress_blocked)
    if not blocked:
        log.warning("!!! outbound internet is REACHABLE from the honeypot (firewall=%s)", config.EGRESS_FIREWALL)
    sender = asyncio.create_task(reporter.sender_loop())
    hardware.start()
    await ssh_server.start()
    await telnet_server.start()
    await web_server.start()
    reporter.emit("sensor_status", **status(blocked))
    log.info("HoneyCam sensor up (egress blocked: %s)", blocked)
    await asyncio.gather(sender, heartbeat(blocked), control.loop())


if __name__ == "__main__":
    asyncio.run(main())
