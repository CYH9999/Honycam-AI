"""One attacker connection (SSH or Telnet): bookkeeping + events."""
import re
import time
from collections import defaultdict

from . import config
from . import ai_client, hardware
from .fakeshell import FakeShell
from .reporter import emit, new_id

DOWNLOAD_TOOLS = re.compile(r"\b(wget|curl|tftp|ftpget)\s")

_active_per_ip: "defaultdict[str, int]" = defaultdict(int)


def ip_allowed(ip: str) -> bool:
    return _active_per_ip[ip] < config.MAX_SESSIONS_PER_IP


class Session:
    def __init__(self, proto: str, src_ip: str, src_port: int, client_version: str = "",
                 kick=None):
        self.id = new_id(proto)
        self.proto = proto
        self.ip = src_ip
        self.port = src_port
        self.started = time.time()
        self.username = None
        self.shell: FakeShell | None = None
        self.prompt_at = time.time()
        self.commands = 0
        self.login_attempts = 0
        self.client = client_version
        self.history: list[dict] = []   # commands + outputs, context for the AI Shell
        _active_per_ip[src_ip] += 1
        emit("session_start", session=self.id, proto=proto, src_ip=src_ip, src_port=src_port,
             client=client_version)
        self.end_reason = ""
        self.token_read = False
        self._kick = kick
        hardware.on_connect(self.id, src_ip, proto, self.kick)

    def kick(self):
        """Close the connection now (the IP was blocked)."""
        self.end_reason = "blocked"
        if self._kick:
            self._kick()

    def check_login(self, username: str, password: str) -> bool:
        self.login_attempts += 1
        ok = (username, password) in config.ACCEPT_CREDS
        emit("login_attempt", session=self.id, proto=self.proto, src_ip=self.ip,
             username=username, password=password, success=ok, attempt=self.login_attempts, client=self.client)
        if ok:
            self.username = username
            self.shell = FakeShell(username)
        hardware.on_login(self.id, ok)
        return ok

    async def run(self, line: str) -> str:
        """Handle one command line; returns output text.

        Known commands  -> static fake shell (instant).
        Unknown command -> AI Shell (via the dashboard). If the AI fails or is off,
                           the static answer is used: the honeypot never stops.
        """
        now = time.time()
        think = round(now - self.prompt_at, 3)   # time from prompt shown -> command received
        line = line[: config.MAX_LINE]
        if not self.shell:
            return ""
        out = self.shell.run(line)
        engine, ai_error = "static", ""
        if self.shell.unknown_hit and line.strip():
            ai_out, engine, ai_error = await ai_client.ask(self, line)
            if ai_out is not None:
                out = ai_out
                if "|" in line and not any(x in line for x in (";", "&&", "||")):
                    for stage in line.split("|")[1:]:
                        out = self.shell._filter(stage.strip(), out)
        self.history.append({"c": line, "o": out[:600]})
        self.commands += 1
        emit("command", session=self.id, proto=self.proto, src_ip=self.ip, command=line,
             output=out[:4000], think_time=think, n=self.commands, engine=engine,
             ai_error=ai_error)
        if config.CLOUD_PASS in out and not self.token_read:   # checked in the output: works for cat, grep, cp ...
            self.token_read = True
            emit("honeytoken_read", session=self.id, proto=self.proto, src_ip=self.ip,
                 path="/mnt/mtd/Config/cloud.conf", command=line)
        hardware.on_command(self.id, download=bool(DOWNLOAD_TOOLS.search(line)))
        return out

    def mark_prompt(self):
        self.prompt_at = time.time()

    def close(self, reason: str):
        _active_per_ip[self.ip] = max(0, _active_per_ip[self.ip] - 1)
        emit("session_end", session=self.id, proto=self.proto, src_ip=self.ip,
             reason=self.end_reason or reason,
             duration=round(time.time() - self.started, 1), commands=self.commands,
             downloads=self.shell.downloads if self.shell else [])
        hardware.on_end(self.id)
