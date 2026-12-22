"""Commands for the device. The honeypot fetches them with a long poll (GET /control)."""
import asyncio
import time

WAIT = 25          # seconds one poll stays open
MAX_AGE = 8        # a command nobody fetched in time is dropped, never executed late


class Control:
    def __init__(self):
        self._pending: list[tuple[float, dict]] = []
        self._wake = asyncio.Event()
        self._poll = 0
        self._last_poll = 0.0
        self._waiting = False

    @property
    def connected(self) -> bool:
        return self._waiting or time.time() - self._last_poll < 3

    def send(self, cmd: str, **args):
        self._pending.append((time.time(), {"cmd": cmd, **args}))
        self._wake.set()

    async def wait(self) -> list[dict]:
        self._poll += 1
        me, end = self._poll, time.time() + WAIT
        self._wake.set()                       # an older poll (dead connection) gives up
        self._waiting = True
        try:
            while me == self._poll:
                now = time.time()
                fresh = [c for t, c in self._pending if now - t < MAX_AGE]
                self._pending.clear()
                if fresh or now >= end:
                    return fresh
                self._wake.clear()
                try:
                    await asyncio.wait_for(self._wake.wait(), end - now)
                except asyncio.TimeoutError:
                    pass
            return []
        finally:
            if me == self._poll:
                self._waiting = False
                self._last_poll = time.time()
