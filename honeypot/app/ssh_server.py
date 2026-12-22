"""Fake SSH service (looks like Dropbear on an IP camera)."""
import asyncio
import logging
import os

import asyncssh

from . import config, hardware
from .session import Session, ip_allowed

log = logging.getLogger("ssh")

# asyncssh turns "\n" into "\r\n" on the terminal by itself
BANNER = (
    f"\n{config.DEVICE_MODEL}  Firmware {config.DEVICE_FIRMWARE}\n\n"
    "BusyBox v1.24.1 (2023-06-11 10:15:32 CST) built-in shell (ash)\n"
    "Enter 'help' for a list of built-in commands.\n\n"
)

_sessions: "dict[asyncssh.SSHServerConnection, Session]" = {}


class HoneySSHServer(asyncssh.SSHServer):
    def connection_made(self, conn):
        self.conn = conn
        ip, port = conn.get_extra_info("peername")[:2]
        if hardware.is_blocked(ip):
            hardware.refused(ip, "ssh")
            conn.abort()
            return
        self.sess = Session("ssh", ip, port, conn.get_extra_info("client_version") or "",
                            kick=conn.abort)
        _sessions[conn] = self.sess
        if not ip_allowed(ip):
            conn.close()

    def connection_lost(self, exc):
        s = _sessions.pop(self.conn, None)
        if s:
            s.close("closed" if exc is None else f"error: {exc.__class__.__name__}")

    def begin_auth(self, username):
        # the client's version string is known once the handshake is done
        self.sess.client = self.conn.get_extra_info("client_version") or ""
        return True  # always ask for a password

    def password_auth_supported(self):
        return True

    def public_key_auth_supported(self):
        return False

    def validate_password(self, username, password):
        return self.sess.check_login(username, password)


async def handle_process(process: asyncssh.SSHServerProcess):
    conn = process.get_extra_info("connection")
    sess = _sessions.get(conn)
    if sess is None or sess.shell is None:
        process.exit(1)
        return

    # "ssh admin@cam 'uname -a'" style: one command, no shell
    if process.command:
        process.stdout.write(await sess.run(process.command))
        process.exit(0)
        return

    process.stdout.write(BANNER)
    while not sess.shell.closed:
        process.stdout.write(sess.shell.prompt)
        sess.mark_prompt()
        try:
            line = await asyncio.wait_for(process.stdin.readline(), timeout=config.IDLE_TIMEOUT)
        except asyncio.TimeoutError:
            process.stdout.write("\ntimed out waiting for input: auto-logout\n")
            break
        except asyncssh.TerminalSizeChanged:
            continue
        except (asyncssh.BreakReceived, asyncssh.SignalReceived):
            process.stdout.write("^C\n")
            continue
        if line == "":  # EOF / Ctrl-D
            break
        out = await sess.run(line.rstrip("\r\n"))
        if out:
            process.stdout.write(out)
    process.exit(0)


async def start():
    if os.path.exists(config.SSH_HOST_KEY):
        key = asyncssh.read_private_key(config.SSH_HOST_KEY)
    else:
        key = asyncssh.generate_private_key("ssh-rsa", key_size=2048)
        os.makedirs(os.path.dirname(config.SSH_HOST_KEY), exist_ok=True)
        key.write_private_key(config.SSH_HOST_KEY)
    server = await asyncssh.create_server(
        HoneySSHServer, "0.0.0.0", config.SSH_PORT,
        server_host_keys=[key],
        server_version="dropbear_2019.78",
        process_factory=handle_process,
        login_timeout=60,
        keepalive_interval=30,
        encoding="utf-8", errors="replace",
    )
    log.info("SSH honeypot listening on %s", config.SSH_PORT)
    return server
