"""HoneyCam AI sensor: starts the fake SSH, Telnet and web services."""
import asyncio
import logging
import socket

from . import config, reporter, ssh_server, telnet_server, web_server

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(name)s] %(message)s")
log = logging.getLogger("main")


def egress_blocked() -> bool:
    """Real check: try to reach the internet. It must FAIL if the firewall works."""
    try:
        socket.create_connection(("1.1.1.1", 443), timeout=3).close()
        return False
    except OSError:
        return True


async def heartbeat():
    while True:
        await asyncio.sleep(30)
        reporter.emit("heartbeat")


async def main():
    blocked = await asyncio.to_thread(egress_blocked)
    if not blocked:
        log.warning("!!! outbound internet is REACHABLE from the honeypot (firewall=%s)", config.EGRESS_FIREWALL)
    sender = asyncio.create_task(reporter.sender_loop())
    await ssh_server.start()
    await telnet_server.start()
    await web_server.start()
    reporter.emit("sensor_status", device=config.DEVICE_MODEL, hostname=config.DEVICE_HOSTNAME,
                  ports={"ssh": config.SSH_PORT, "telnet": config.TELNET_PORT, "http": config.WEB_PORT},
                  egress_firewall=config.EGRESS_FIREWALL, egress_blocked=blocked)
    log.info("HoneyCam sensor up (egress blocked: %s)", blocked)
    await asyncio.gather(sender, heartbeat())


if __name__ == "__main__":
    asyncio.run(main())
