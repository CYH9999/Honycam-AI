"""Data of the printable incident report. Everything comes from stored events.
The page escapes every string; nothing here is HTML."""
import ipaddress
import time

from .analyst import CLOUD_ADVICE, DOWNLOAD, SEVERITIES, analyse_rules

MAX_COMMANDS = 12      # both limits keep the report on one or two pages
MAX_ROWS = 18


def _short(text, n) -> str:
    text = " ".join(str(text or "").split())
    return text if len(text) <= n else text[: n - 1] + "…"


def _timeline(events: list[dict]) -> list[dict]:
    rows, failed, commands, refused, kinds = [], [], 0, [], set()

    def add(ev, text, important=False):
        # the first event of every important kind always stays in the report
        first = important and ev["type"] not in kinds
        kinds.add(ev["type"])
        rows.append({"ts": ev["ts"], "text": text, "important": important, "keep": first or ev["type"] == "ip_blocked"})

    def flush():
        if failed:
            last = failed[-1]
            who = f"{_short(last.get('username'), 16)} / {_short(last.get('password'), 16)}"
            add(failed[0], f"{len(failed)} failed logins, last {who}" if len(failed) > 1 else f"Failed login {who}")
            failed.clear()

    seen = set()
    for e in events:
        t, proto = e["type"], (e.get("proto") or "").upper()
        if t == "login_attempt" and not e.get("success"):
            failed.append(e)
            continue
        if t in ("login_attempt", "command", "honeytoken_read", "honeytoken_used", "ip_blocked"):
            flush()
        if t == "session_start" and proto not in seen:
            seen.add(proto)
            add(e, f"First {proto} connection")
        elif t == "login_attempt":
            add(e, f"{proto} login accepted: {_short(e.get('username'), 16)} / {_short(e.get('password'), 16)}", True)
        elif t == "command":
            commands += 1
            if commands <= MAX_COMMANDS:
                cmd = e.get("command", "")
                add(e, ("Download attempt: " if DOWNLOAD.search(cmd) else "Command: ") + _short(cmd, 64))
        elif t == "honeytoken_read":
            add(e, "Opened the planted cloud password file (honeytoken)", True)
        elif t == "honeytoken_used":
            by = e.get("read_by")
            add(e, "Used the stolen cloud password" + (f", file read by {by}" if by else ""), True)
        elif t == "ip_blocked":
            add(e, f"Blocked by the operator, {int(e.get('closed_sessions') or 0)} connection(s) closed", True)
        elif t == "connection_refused":
            refused.append(e)
    flush()
    if commands > MAX_COMMANDS:
        last = [e for e in events if e["type"] == "command"][-1]
        add(last, f"{commands - MAX_COMMANDS} more commands (not listed)")
    if refused:
        add(refused[0], f"{max(int(e.get('total') or 1) for e in refused)} new connection(s) refused after the block")
    rows.sort(key=lambda r: r["ts"])
    if len(rows) > MAX_ROWS:
        chosen = sorted(range(len(rows)), key=lambda i: (not rows[i]["keep"], i))[:MAX_ROWS]
        hidden = len(rows) - len(chosen)
        rows = [rows[i] for i in sorted(chosen)]
        rows.append({"ts": rows[-1]["ts"], "text": f"{hidden} more events (not listed)", "important": False})
    return rows


def build_report(db, ip: str, sessions: list[dict]) -> dict:
    addr = ipaddress.ip_address(ip)              # raises ValueError: no rule for anything else
    addr = type(addr)(int(addr))                 # numbers only: drops an IPv6 "%zone" text
    start = min(s["started"] for s in sessions)
    end = max(s["ended"] or s["last"] for s in sessions)
    # refused connections and the block belong to the visit, but not to a session
    events = db.ip_events(ip, start - 1, end + 600)
    ids = {s["id"] for s in sessions}
    events = [e for e in events if not e.get("session") or e["session"] in ids]
    stored = [s["analysis"] for s in sessions if s["analysis"]]
    a = max(stored, key=lambda a: (SEVERITIES.index(a["severity"]), a["time"])) if stored \
        else analyse_rules(sessions, events)

    read = [e for e in events if e["type"] == "honeytoken_read"]
    used = [e for e in events if e["type"] == "honeytoken_used"]
    token = []
    if read:
        token.append({"ts": read[0]["ts"], "text": "This attacker opened the planted cloud password file."})
        for e in db.after("honeytoken_used", read[0]["ts"]):
            if e.get("src_ip") != ip and ip in (e.get("read_by") or "").split(" or "):
                token.append({"ts": e["ts"], "text": f"The password was then used from {e['src_ip']}."})
                break
    if used:
        by = used[0].get("read_by")
        token.append({"ts": used[0]["ts"], "text": "This attacker used the stolen cloud password."
                      + (f" The file was read by {by}." if by else " It is not known who read the file.")})

    defence = a["defence"]
    if (used or len(token) > 1) and "cloud" not in defence.lower():      # the password was really used
        defence = f"{CLOUD_ADVICE} {defence}"

    blocks = [e for e in events if e["type"] == "ip_blocked"]
    blocked = None
    if blocks:
        lifted = next((e["ts"] for e in db.after("ip_unblocked", blocks[-1]["ts"]) if ip in e.get("ips", [])), None)
        blocked = {"ts": blocks[-1]["ts"], "lifted": lifted}
    return {
        "ip": str(addr), "created": time.time(), "start": start, "end": end,
        "services": sorted({s["proto"].upper() for s in sessions}), "connections": len(sessions),
        "actor": a["actor"], "severity": a["severity"], "goal": a["goal"], "summary": a["summary"],
        "source": a["source"], "defence": defence, "reasons": [_short(r, 90) for r in a["reasons"]], "techniques": [{**t, "evidence": _short(t["evidence"], 76)} for t in a["techniques"]],
        "timeline": _timeline(events), "honeytoken": token, "blocked": blocked,
        "rule": f"{'iptables' if addr.version == 4 else 'ip6tables'} -I INPUT -s {addr} -j DROP",
    }
