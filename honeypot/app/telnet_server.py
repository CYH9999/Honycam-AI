"""Fake Telnet service (the classic IoT-botnet target, e.g. Mirai)."""
import asyncio
import logging

from . import config, hardware
from .session import Session, ip_allowed

log = logging.getLogger("telnet")

IAC, DONT, DO, WONT, WILL, SB, SE = 255, 254, 253, 252, 251, 250, 240
ECHO, SGA = 1, 3


class TelnetIO:
    """Byte stream -> text lines. Removes Telnet negotiation and does the echo itself."""

    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        self.r, self.w = reader, writer
        self.pending = bytearray()   # received bytes not processed yet (bots send many lines at once)
        self.state = 0               # 0 data, 1 after IAC, 2 option byte, 3 in SB, 4 IAC inside SB
        self.after_cr = False        # swallow the LF / NUL that follows a CR
        self.echo = True

    def send(self, text: str):
        self.w.write(text.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8", "replace"))

    def _echo(self, data: bytes):
        if self.echo:
            self.w.write(data)

    async def readline(self) -> str | None:
        """Return one line, or None when the client disconnected."""
        line = bytearray()
        while True:
            if not self.pending:
                chunk = await asyncio.wait_for(self.r.read(1024), timeout=config.IDLE_TIMEOUT)
                if not chunk:
                    return None
                self.pending.extend(chunk)
            while self.pending:
                b = self.pending.pop(0)
                st = self.state
                if st == 1:
                    self.state = 2 if b in (DO, DONT, WILL, WONT) else (3 if b == SB else 0)
                    continue
                if st == 2:
                    self.state = 0
                    continue
                if st == 3:
                    if b == IAC:
                        self.state = 4
                    continue
                if st == 4:
                    self.state = 0 if b == SE else 3
                    continue
                if b == IAC:
                    self.state = 1
                    continue
                if self.after_cr:
                    self.after_cr = False
                    if b in (10, 0):
                        continue
                if b == 13 or b == 10:
                    self.after_cr = b == 13
                    self._echo(b"\r\n")
                    return line.decode("utf-8", "replace")
                if b == 0:
                    continue
                if b in (8, 127):                      # backspace
                    if line:
                        line.pop()
                        self._echo(b"\b \b")
                    continue
                if b == 3:                             # Ctrl-C
                    self._echo(b"^C\r\n")
                    return ""
                if len(line) < config.MAX_LINE:
                    line.append(b)
                    self._echo(bytes([b]))


async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
    ip, port = writer.get_extra_info("peername")[:2]
    if hardware.is_blocked(ip):
        hardware.refused(ip, "telnet")
        writer.transport.abort()
        return
    if not ip_allowed(ip):
        writer.close()
        return
    sess = Session("telnet", ip, port, kick=writer.transport.abort)
    io = TelnetIO(reader, writer)
    reason = "closed"
    try:
        # server echoes + suppress go-ahead: normal for embedded telnetd
        writer.write(bytes([IAC, WILL, ECHO, IAC, WILL, SGA, IAC, DO, SGA]))
        io.send(f"\n{config.DEVICE_MODEL}\n\n")
        for attempt in range(3):
            io.echo = True
            io.send(f"{config.DEVICE_HOSTNAME} login: ")
            await writer.drain()
            user = await io.readline()
            if user is None:
                reason = "disconnected_at_login"
                return
            io.echo = False
            io.send("Password: ")
            await writer.drain()
            pw = await io.readline()
            if pw is None:
                reason = "disconnected_at_login"
                return
            io.send("\n")
            if sess.check_login(user.strip(), pw.strip()):
                break
            await asyncio.sleep(1)
            io.send("Login incorrect\n")
        else:
            reason = "auth_failed"
            return

        io.echo = True
        io.send("\nBusyBox v1.24.1 (2023-06-11 10:15:32 CST) built-in shell (ash)\n"
                "Enter 'help' for a list of built-in commands.\n\n")
        while not sess.shell.closed:
            io.send(sess.shell.prompt)
            await writer.drain()
            sess.mark_prompt()
            line = await io.readline()
            if line is None:
                break
            out = await sess.run(line)
            if out:
                io.send(out)
    except asyncio.TimeoutError:
        reason = "idle_timeout"
        try:
            io.send("\ntimed out waiting for input: auto-logout\n")
        except Exception:
            pass
    except (ConnectionError, OSError) as e:
        reason = f"error: {e.__class__.__name__}"
    finally:
        sess.close(reason)
        try:
            await writer.drain()
            writer.close()
        except Exception:
            pass


async def start():
    server = await asyncio.start_server(handle, "0.0.0.0", config.TELNET_PORT)
    log.info("Telnet honeypot listening on %s", config.TELNET_PORT)
    return server
