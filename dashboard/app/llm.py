"""LLM provider (switchable from .env).

Any OpenAI-compatible API works by changing three lines in .env:
  LLM_BASE_URL   default https://api.groq.com/openai/v1   (Groq, free tier)
  LLM_MODEL      default openai/gpt-oss-20b                 (Groq replacement of llama-3.1-8b-instant)
  LLM_API_KEY    default = GROQ_API_KEY
Examples: OpenAI https://api.openai.com/v1 · Gemini https://generativelanguage.googleapis.com/v1beta/openai
          · local Ollama http://host.docker.internal:11434/v1
Set LLM_ENABLED=0 to switch all AI off (the honeypot then uses its static replies only).
"""
import asyncio
import logging
import os
import re
import time

import aiohttp

log = logging.getLogger("llm")


class LLM:
    def __init__(self):
        self.base = os.environ.get("LLM_BASE_URL", "https://api.groq.com/openai/v1").rstrip("/")
        self.model = os.environ.get("LLM_MODEL", "openai/gpt-oss-20b")
        self.key = os.environ.get("LLM_API_KEY") or os.environ.get("GROQ_API_KEY", "")
        self.enabled = os.environ.get("LLM_ENABLED", "1") != "0" and bool(self.key)
        self.timeout = float(os.environ.get("LLM_TIMEOUT", "5"))
        self.calls = 0
        self.failures = 0
        self.last_error = ""
        self.last_ok = 0.0
        self.last_finish = ""
        self._down_until = 0.0         # no internet: do not make every command wait for a timeout
        self._http: aiohttp.ClientSession | None = None

    def status(self) -> dict:
        if not self.key:
            state = "no_key"
        elif not self.enabled:
            state = "off"
        elif self.failures:
            state = "error"            # last call failed: honeypot is using static replies
        else:
            state = "ok"
        return {"state": state, "model": self.model, "calls": self.calls, "error": self.last_error}

    async def selftest(self):
        """One tiny request at startup, so the dashboard shows at once if the AI really works."""
        if not self.enabled:
            return
        try:
            await self.chat([{"role": "user", "content": "Reply with: OK"}], max_tokens=5, room=200)
            log.info("LLM self-test OK (%s)", self.model)
        except Exception:
            log.warning("LLM self-test FAILED: %s", self.last_error)

    async def chat(self, messages: list[dict], max_tokens=400, temperature=0.2, room=400) -> str:
        """One chat completion. Raises on any failure (callers fall back)."""
        if not self.enabled:
            raise RuntimeError("LLM disabled")
        if time.time() < self._down_until:
            raise RuntimeError(self.last_error)
        if self._http is None or self._http.closed:
            self._http = aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=self.timeout))
        self.calls += 1
        body = {"model": self.model, "messages": messages,
                "max_tokens": max_tokens, "temperature": temperature}
        if "gpt-oss" in self.model:
            # reasoning model: think briefly (speed) and leave some room for it. Not more than needed:
            # Groq counts the whole reservation against the free limit (8000 tokens per minute)
            body["reasoning_effort"] = "low"
            body["max_tokens"] = max_tokens + room
            if "groq.com" in self.base:
                body["include_reasoning"] = False
        try:
            async with self._http.post(
                f"{self.base}/chat/completions",
                headers={"Authorization": f"Bearer {self.key}"},
                json=body,
            ) as r:
                data = await r.json(content_type=None)
                if r.status != 200:
                    msg = (data.get("error") or {}).get("message", "") if isinstance(data, dict) else ""
                    raise RuntimeError(f"HTTP {r.status} {msg}"[:200])
                choice = data["choices"][0]
                text = choice["message"].get("content") or ""
                self.last_finish = choice.get("finish_reason", "")
                if not text and choice.get("finish_reason") == "length":
                    raise RuntimeError("model used all tokens before answering")
            self.last_ok, self.last_error, self.failures = time.time(), "", 0
            return text
        except Exception as e:
            self.failures += 1
            self.last_error = re.sub(r"`?org_\w+`?", "", str(e) or e.__class__.__name__)[:200]
            if isinstance(e, (aiohttp.ClientConnectionError, asyncio.TimeoutError)):
                self._down_until = time.time() + 20
            log.warning("LLM call failed: %s", self.last_error)
            raise
