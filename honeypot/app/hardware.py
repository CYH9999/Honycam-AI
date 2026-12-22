"""The "device" side of the honeypot: LEDs, buzzer, button and a small display.

This is ordinary gpiozero code. In the lab container GPIOZERO_PIN_FACTORY=mock is
set, so the pins are virtual. On a physical Raspberry Pi the same code drives real
parts after changing the pin factory (for example to lgpio).

Honest limits:
- the OLED is SIMULATED: a Python object that holds up to 4 text lines. There is no
  I2C driver behind GPIO2 / GPIO3.
- the block works inside this program (it closes and refuses connections). It is not
  a kernel firewall rule, and it is forgotten when the honeypot restarts.

Threads: gpiozero runs blink(), beep() and callbacks in its own threads. Everything
that touches our state is handed to the asyncio loop with call_soon_threadsafe.
"""
import asyncio
import logging
import time
from typing import Callable

from gpiozero import LED, Button, Buzzer

from .reporter import emit

log = logging.getLogger("hardware")

PIN_GREEN, PIN_AMBER, PIN_RED, PIN_BUZZER, PIN_BUTTON = 17, 27, 22, 24, 25

LOGIN_BLINK = 1.2     # seconds the amber LED keeps blinking after a login attempt
RED_HOLD = 4.0        # the red LED stays on at least this long after a login: a bot is in and
                      # out in under a second. After that only an open SSH/Telnet shell keeps
                      # it on. A web page that is simply left open does not.
SHELLS = ("ssh", "telnet")
VERDICT_SHOW = 30.0   # how long the last verdict stays on the display after the attack
REFUSED_EVERY = 1.0   # at most one "connection_refused" event per second and IP


class SimulatedOLED:
    """128x64 text display, 4 lines of 21 characters. Simulated: no I2C traffic."""
    ROWS, COLS = 4, 21

    def __init__(self):
        self.lines: list[str] = []

    def show(self, *lines: str) -> bool:
        """Set the text. Returns True when something changed."""
        new = ["".join(c if " " <= c <= "~" else "?" for c in str(l))[: self.COLS]
               for l in lines[: self.ROWS]]
        if new == self.lines:
            return False
        self.lines = new
        return True


class _Reported:
    """Mixin: report every real level change of an output pin (also from blink threads)."""
    def _write(self, value):
        before = self.pin.state
        super()._write(value)
        after = self.pin.state
        if before != after:
            _from_thread(_pin_changed, self.pin_number, int(after))

    pin_number = 0


class ReportedLED(_Reported, LED):
    pass


class ReportedBuzzer(_Reported, Buzzer):
    pass


_loop: asyncio.AbstractEventLoop | None = None
green = amber = red = buzzer = button = None
oled = SimulatedOLED()

_levels: dict[int, int] = {}
_open: dict[str, dict] = {}            # session id -> {ip, proto, last, logged_in, commands, attempts, kick}
_blocked: dict[str, int] = {}          # ip -> refused connections since the block
_verdicts: dict[str, tuple[str, float]] = {}   # ip -> (text, time)
_refused_at: dict[str, float] = {}
_red_until = 0.0
_blink_until = 0.0
_alert: tuple[list[str], float] | None = None  # temporary display message
_last_blocked = ""
_shown_target: str | None = None               # session id of the target last sent to the dashboard
_block_hooks: list[Callable[[str], int]] = []  # extra clean-up per service (web cookies)


# ------------------------------------------------------------------ plumbing
def _from_thread(fn, *args):
    if _loop is not None:
        _loop.call_soon_threadsafe(fn, *args)


def _pin_changed(pin: int, level: int):
    _levels[pin] = level
    _publish()


def state() -> dict:
    """Full state. Pin values are electrical levels: the button is pulled up, 0 = pressed."""
    target = _target()
    return {"pins": {str(k): v for k, v in _levels.items()}, "display": list(oled.lines),
            "blocked": sorted(_blocked), "target": target["ip"] if target else None,
            "target_proto": target["proto"] if target else None,
            "target_mobile": bool(target and target["mobile"])}


def _publish():
    global _shown_target
    target = _target()
    _shown_target = target["sid"] if target else None
    emit("gpio", state=state())


def start():
    """Create the devices. Called once from the running event loop."""
    global _loop, green, amber, red, buzzer, button
    _loop = asyncio.get_running_loop()

    def make(cls, pin):
        dev = cls(pin)
        dev.pin_number = pin
        _levels[pin] = int(dev.pin.state)
        return dev

    green, amber, red = (make(ReportedLED, p) for p in (PIN_GREEN, PIN_AMBER, PIN_RED))
    buzzer = make(ReportedBuzzer, PIN_BUZZER)
    button = Button(PIN_BUTTON, pull_up=True)
    _levels[PIN_BUTTON] = int(button.pin.state)
    button.when_pressed = _on_button_pressed
    button.when_released = lambda: _from_thread(_pin_changed, PIN_BUTTON, 1)
    green.on()
    _refresh()


def _on_button_pressed():
    """gpiozero callback of GPIO25: this, and nothing else, triggers the block."""
    _from_thread(_pin_changed, PIN_BUTTON, 0)
    _from_thread(block_current)


# ------------------------------------------------------------------ outputs
def _refresh():
    """Set LEDs and display from the combined state of all open sessions."""
    now = time.time()
    if now < _blink_until:
        pass                                    # amber is blinking: leave it alone
    elif _open:
        amber.on()
    else:
        amber.off()
    if any(_in_shell(s) for s in _open.values()) or now < _red_until:
        red.on()
    else:
        red.off()
    target = _target()
    changed = oled.show(*_screen(now))
    if changed or (target["sid"] if target else None) != _shown_target:
        _publish()                              # button text, display and block share one target


def _later(seconds: float):
    _loop.call_later(seconds + 0.05, _refresh)


def _screen(now: float) -> list[str]:
    if _alert and now < _alert[1]:
        return _alert[0]
    s = _target()
    if s:
        verdict = _verdicts.get(s["ip"], ("", 0))[0]
        proto = s["proto"].upper()
        if s["logged_in"] and proto == "HTTP":
            return ["WEB LOGIN", s["ip"], "", verdict]
        if s["logged_in"]:
            return ["ATTACKER LOGGED IN", s["ip"], f"{proto}  COMMANDS: {s['commands']}", verdict]
        if s["attempts"]:
            return [f"{proto} LOGIN ATTEMPT", s["ip"], f"FAILED: {s['attempts']}", verdict]
        return [f"{proto} CONNECTED", s["ip"], "", verdict]
    if _last_blocked in _blocked:
        n = _blocked[_last_blocked]
        return ["BLOCKED", _last_blocked, f"REFUSED: {n}" if n else "",
                _verdicts.get(_last_blocked, ("", 0))[0]]
    recent = max(_verdicts.items(), key=lambda kv: kv[1][1], default=None)
    if recent and now - recent[1][1] < VERDICT_SHOW:
        return ["LAST ATTACKER", recent[0], recent[1][0]]
    return ["HONEYCAM ONLINE", "WAITING FOR", "CONNECTIONS"]


def _show_alert(seconds: float, *lines: str):
    global _alert
    _alert = (list(lines), time.time() + seconds)
    _refresh()
    _later(seconds)


def _beep(n: int):
    buzzer.beep(on_time=0.12, off_time=0.10, n=n, background=True)


# ------------------------------------------------------------------ session hooks
def _in_shell(s: dict) -> bool:
    return s["logged_in"] and s["proto"] in SHELLS


def _target() -> dict | None:
    """The attacker the button blocks: a logged-in SSH/Telnet session first,
    then the most recent activity. An open web page never hides a shell."""
    return max(_open.values(), key=lambda s: (_in_shell(s), s["last"]), default=None)


def on_connect(sid: str, ip: str, proto: str, kick: Callable[[], None] | None = None, mobile: bool = False):
    _open[sid] = {"sid": sid, "ip": ip, "proto": proto, "last": time.time(), "logged_in": False,
                  "commands": 0, "attempts": 0, "kick": kick, "mobile": mobile}
    _refresh()


def on_activity(sid: str):
    if sid in _open:
        _open[sid]["last"] = time.time()
        _refresh()


def on_login(sid: str, ok: bool):
    global _blink_until, _red_until
    s = _open.get(sid)
    if not s:
        return
    s["last"] = time.time()
    if time.time() >= _blink_until:
        amber.blink(on_time=0.12, off_time=0.12, background=True)
    _blink_until = time.time() + LOGIN_BLINK
    _later(LOGIN_BLINK)
    if ok:
        s["logged_in"] = True
        _red_until = time.time() + RED_HOLD
        _later(RED_HOLD)
        _beep(2)
    else:
        s["attempts"] += 1
    _refresh()


def on_command(sid: str, download: bool = False):
    s = _open.get(sid)
    if not s:
        return
    s["last"] = time.time()
    s["commands"] += 1
    if download:
        _beep(1)
    _refresh()


def on_token_used(sid: str, ip: str):
    """Somebody logged in with the planted cloud password."""
    global _red_until
    _red_until = time.time() + 10
    if sid in _open:
        _open[sid].update(last=time.time(), logged_in=True)
    _beep(6)
    _show_alert(10, "STOLEN KEY USED", ip)


def on_end(sid: str):
    _open.pop(sid, None)
    _refresh()


# ------------------------------------------------------------------ block
def is_blocked(ip: str) -> bool:
    return ip in _blocked


def refused(ip: str, proto: str):
    """A blocked IP tried to connect again: count it, report it (rate limited)."""
    _blocked[ip] = _blocked.get(ip, 0) + 1
    now = time.time()
    if now - _refused_at.get(ip, 0) >= REFUSED_EVERY:
        _refused_at[ip] = now
        emit("connection_refused", src_ip=ip, proto=proto, total=_blocked[ip])
        _refresh()


def on_block(hook: Callable[[str], int]):
    _block_hooks.append(hook)


def block_current():
    """Block the current target on all three services."""
    global _last_blocked, _red_until, _blink_until
    s = _target()
    if not s:
        _show_alert(4, "NO ACTIVE ATTACKER")
        return
    ip = s["ip"]
    _blocked[ip], _last_blocked = 0, ip
    _red_until = _blink_until = 0.0
    mine = [x for x in _open.values() if x["ip"] == ip]
    emit("ip_blocked", src_ip=ip, session=s["sid"], proto=s["proto"], closed_sessions=len(mine))
    log.info("blocked %s (%d open sessions closed)", ip, len(mine))
    for x in mine:
        _open.pop(x["sid"], None)
        if x["kick"]:
            try:
                x["kick"]()
            except Exception as e:             # one broken socket must not stop the block
                log.warning("closing %s failed: %s", x["sid"], e)
    for hook in _block_hooks:
        hook(ip)
    _show_alert(6, "BLOCKED", ip, "", _verdicts.get(ip, ("", 0))[0])


def unblock_all():
    global _alert
    ips = sorted(_blocked)
    _blocked.clear()
    _refused_at.clear()
    _alert = None
    if ips:
        emit("ip_unblocked", ips=ips)
        log.info("unblocked %s", ", ".join(ips))
    _refresh()
    _publish()


async def press_button():
    """Press the block button through its pin (requested by the dashboard)."""
    pin = button.pin
    if hasattr(pin, "drive_low"):              # virtual pin: really pull it to ground
        pin.drive_low()
        await asyncio.sleep(0.35)
        pin.drive_high()
    else:                                      # a physical pin can only be pressed by hand
        block_current()


def forget():
    """Reset demo: drop old verdicts and temporary messages."""
    global _alert, _red_until
    _verdicts.clear()
    _alert, _red_until = None, 0.0


def set_verdict(ip: str, text: str):
    _verdicts[ip] = (text[: SimulatedOLED.COLS], time.time())
    global _alert
    if _alert and _alert[0][:2] == ["BLOCKED", ip]:
        _alert = (["BLOCKED", ip, "", text], _alert[1])
    _refresh()
    _later(VERDICT_SHOW)
