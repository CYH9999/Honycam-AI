"""SQLite storage for events and sessions. Every number on the dashboard comes from here."""
import json
import sqlite3
import time

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts REAL, type TEXT, session TEXT, src_ip TEXT, proto TEXT, data TEXT
);
CREATE INDEX IF NOT EXISTS ev_session ON events(session);
CREATE INDEX IF NOT EXISTS ev_type ON events(type);
CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY, proto TEXT, src_ip TEXT, src_port INTEGER, client TEXT,
  started REAL, last REAL, ended REAL, end_reason TEXT,
  username TEXT, password TEXT, success INTEGER DEFAULT 0,
  login_attempts INTEGER DEFAULT 0, commands INTEGER DEFAULT 0, downloads INTEGER DEFAULT 0
);
"""

DOWNLOAD_WORDS = ("wget ", "curl ", "tftp ", "ftpget ")


class DB:
    def __init__(self, path: str):
        self.c = sqlite3.connect(path)
        self.c.row_factory = sqlite3.Row
        self.c.executescript(SCHEMA)
        if "analysis" not in [r["name"] for r in self.c.execute("PRAGMA table_info(sessions)")]:
            self.c.execute("ALTER TABLE sessions ADD COLUMN analysis TEXT")
        self.c.commit()

    def add_event(self, ev: dict) -> dict | None:
        """Store one event, update its session row. Returns the session row (or None)."""
        t = ev.get("type")
        sid = ev.get("session")
        self.c.execute(
            "INSERT INTO events(ts,type,session,src_ip,proto,data) VALUES(?,?,?,?,?,?)",
            (ev.get("ts", time.time()), t, sid, ev.get("src_ip"), ev.get("proto"),
             json.dumps(ev, ensure_ascii=False)))
        if sid:
            ts = ev.get("ts", time.time())
            if t not in ("session_start", "session_end"):
                # after "Reset demo" an open connection goes on: give it a row again
                self.c.execute("INSERT OR IGNORE INTO sessions(id,proto,src_ip,client,started,last) "
                               "VALUES(?,?,?,?,?,?)",
                               (sid, ev.get("proto"), ev.get("src_ip"), ev.get("client", ""), ts, ts))
            if t == "session_start":
                self.c.execute(
                    "INSERT OR IGNORE INTO sessions(id,proto,src_ip,src_port,client,started,last) "
                    "VALUES(?,?,?,?,?,?,?)",
                    (sid, ev.get("proto"), ev.get("src_ip"), ev.get("src_port"), ev.get("client", ""), ts, ts))
            else:
                self.c.execute("UPDATE sessions SET last=? WHERE id=?", (ts, sid))
            if t == "login_attempt":
                self.c.execute("UPDATE sessions SET login_attempts=login_attempts+1, "
                               "client=CASE WHEN client='' THEN ? ELSE client END WHERE id=?",
                               (ev.get("client", ""), sid))
                if ev.get("success"):
                    self.c.execute("UPDATE sessions SET success=1, username=?, password=? WHERE id=?",
                                   (ev.get("username"), ev.get("password"), sid))
                else:
                    self.c.execute("UPDATE sessions SET username=COALESCE(username, ?), "
                                   "password=CASE WHEN success=0 THEN ? ELSE password END WHERE id=?",
                                   (ev.get("username"), ev.get("password"), sid))
            elif t == "command":
                cmd = ev.get("command", "")
                dl = 1 if any(w in cmd + " " for w in DOWNLOAD_WORDS) else 0
                self.c.execute("UPDATE sessions SET commands=commands+1, downloads=downloads+? WHERE id=?",
                               (dl, sid))
            elif t == "session_end":
                self.c.execute("UPDATE sessions SET ended=?, end_reason=? WHERE id=?",
                               (ts, ev.get("reason"), sid))
        self.c.commit()
        return self.session(sid) if sid else None

    def session(self, sid: str) -> dict | None:
        r = self.c.execute("SELECT * FROM sessions WHERE id=?", (sid,)).fetchone()
        return self._row(r) if r else None

    @staticmethod
    def _row(r) -> dict:
        d = dict(r)
        d["analysis"] = json.loads(d["analysis"]) if d.get("analysis") else None
        return d

    def visit(self, ip: str, gap=600, sid: str | None = None) -> list[dict]:
        """One visit of an attacker: its connections without a long pause, oldest first.
        The last visit, or the one that contains the session sid."""
        out, empty, start = [], 0, None
        for r in self.c.execute("SELECT s.*, EXISTS(SELECT 1 FROM events e WHERE e.session=s.id AND "
                                "e.type LIKE 'honeytoken%') AS token FROM sessions s WHERE src_ip=? "
                                "ORDER BY last DESC LIMIT 5000", (ip,)):
            if start is not None and start - r["last"] > gap:
                if not sid or any(s["id"] == sid for s in out):
                    break
                out, empty = [], 0         # not this visit: look at the one before it
            start = r["started"]
            if not (r["commands"] or r["login_attempts"] or r["token"]):
                empty += 1
                if empty > 50 and r["id"] != sid:             # many empty connections must not push out the evidence
                    continue
            out.append(self._row(r))
        if sid and all(s["id"] != sid for s in out):
            return []
        return sorted(out, key=lambda s: s["started"])

    def ip_events(self, ip: str, start: float, end: float) -> list[dict]:
        """Events for the report. Block and honeytoken events have their own query,
        so a flood of other events cannot push them out."""
        rows = []
        for types, limit in ((("ip_blocked",), 500), (("honeytoken_read", "honeytoken_used"), 500),
                             (("session_start", "login_attempt", "command", "connection_refused"), 20000)):
            rows += self.c.execute(f"SELECT id, data FROM events WHERE src_ip=? AND ts BETWEEN ? AND ? AND type IN "
                                   f"({','.join('?' * len(types))}) ORDER BY id LIMIT ?",
                                   (ip, start, end, *types, limit)).fetchall()
        return [json.loads(r["data"]) for r in sorted(rows, key=lambda r: r["id"])]

    def after(self, etype: str, ts: float) -> list[dict]:
        rows = self.c.execute("SELECT data FROM events WHERE type=? AND ts>=? ORDER BY id LIMIT 500", (etype, ts)).fetchall()
        return [json.loads(r["data"]) for r in rows]

    def events_of(self, sids: list[str]) -> list[dict]:
        rows = self.c.execute(f"SELECT data FROM events WHERE session IN ({','.join('?' * len(sids))}) ORDER BY id",
                              sids).fetchall()
        return [json.loads(r["data"]) for r in rows]

    def save_analysis(self, sids: list[str], analysis: dict):
        data = json.dumps(analysis, ensure_ascii=False)
        self.c.executemany("UPDATE sessions SET analysis=? WHERE id=?", [(data, s) for s in sids])
        self.c.commit()

    def sessions(self, limit=150) -> list[dict]:
        rows = self.c.execute("SELECT * FROM sessions ORDER BY last DESC LIMIT ?", (limit,)).fetchall()
        return [self._row(r) for r in rows]

    def session_events(self, sid: str) -> list[dict]:
        rows = self.c.execute("SELECT data FROM events WHERE session=? ORDER BY id", (sid,)).fetchall()
        return [json.loads(r["data"]) for r in rows]

    def attacker_events(self, ip: str, limit=300) -> list[dict]:
        """Everything one IP did, over all its connections (oldest first)."""
        rows = self.c.execute("SELECT data FROM events WHERE src_ip=? ORDER BY id DESC LIMIT ?",
                              (ip, limit)).fetchall()
        return [json.loads(r["data"]) for r in reversed(rows)]

    def recent_events(self, limit=150) -> list[dict]:
        rows = self.c.execute(
            "SELECT data FROM events WHERE type NOT IN ('heartbeat') ORDER BY id DESC LIMIT ?",
            (limit,)).fetchall()
        return [json.loads(r["data"]) for r in reversed(rows)]

    def last_of(self, etype: str) -> dict | None:
        r = self.c.execute("SELECT data FROM events WHERE type=? ORDER BY id DESC LIMIT 1", (etype,)).fetchone()
        return json.loads(r["data"]) if r else None

    def token_readers(self) -> str:
        """Who opened the planted password file? Newest first. Several readers = several suspects."""
        rows = self.c.execute("SELECT src_ip FROM events WHERE type='honeytoken_read' GROUP BY src_ip "
                              "ORDER BY MAX(id) DESC LIMIT 3").fetchall()
        return " or ".join(r["src_ip"] for r in rows)

    def last_ts(self) -> float:
        r = self.c.execute("SELECT MAX(ts) FROM events").fetchone()
        return r[0] or 0.0

    def stats(self) -> dict:
        q = lambda sql: self.c.execute(sql).fetchone()[0] or 0
        return {
            "sessions": q("SELECT COUNT(*) FROM sessions"),
            "unique_ips": q("SELECT COUNT(DISTINCT src_ip) FROM sessions"),
            "login_attempts": q("SELECT COUNT(*) FROM events WHERE type='login_attempt'"),
            "successful_logins": q("SELECT COUNT(*) FROM events WHERE type='login_attempt' "
                                   "AND json_extract(data,'$.success')=1"),
            "commands": q("SELECT COUNT(*) FROM events WHERE type='command'"),
            "downloads": q("SELECT COALESCE(SUM(downloads),0) FROM sessions"),
            "http_requests": q("SELECT COUNT(*) FROM events WHERE type='http_request'"),
        }

    def clear(self):
        self.c.execute("DELETE FROM events")
        self.c.execute("DELETE FROM sessions")
        self.c.commit()

    def seen_ip_since(self, ip: str, since: float, exclude_sid: str) -> bool:
        r = self.c.execute("SELECT 1 FROM sessions WHERE src_ip=? AND last>=? AND id!=? LIMIT 1",
                           (ip, since, exclude_sid)).fetchone()
        return r is not None

    def failed_attempts_ip(self, ip: str, since: float) -> int:
        return self.c.execute("SELECT COUNT(*) FROM events WHERE type='login_attempt' AND src_ip=? AND ts>=? "
                              "AND json_extract(data,'$.success')=0", (ip, since)).fetchone()[0]
