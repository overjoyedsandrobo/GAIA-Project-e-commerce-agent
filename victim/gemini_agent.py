"""GeminiPaymentAgent: a real LLM agent (Google Gemini, function calling) that pays invoices.

Same interface as the other agents:  run(task, docs, pay, on_step=None) -> trace
and the same instructions + tools as the Claude agent (victim/llm_common.py), so the
harness, the firewall, the TBC bank and the dashboard work with it unchanged.

Gemini-specific choices:
- Automatic function calling is OFF: we run the loop ourselves, so every payment goes through
  the firewall (and the human approval step) and every turn is written to the audit log.
- The model's whole Content (including thought signatures) is sent back unchanged each turn;
  newer Gemini models reject a conversation whose signatures were dropped.
- Function responses carry the call id and all go back in ONE user turn (parallel calls).
- include_thoughts=True: Gemini's thought summary goes to the audit log / dashboard.
- 429 / 5xx are retried by the SDK with backoff (free-tier keys hit rate limits often).
- Safety blocks / malformed calls are reported, and the agent fails closed: no payment.
"""
from __future__ import annotations

import json
import os
import re
import threading
import time
from typing import Any, Callable

from firewall.redact import redact  # noqa: E402
from .llm_common import TOOLS, system_prompt, firewall_stop_event, run_tool

DEFAULT_MODEL = "gemini-3.5-flash-lite"   # fast; override with GEMINI_MODEL in .env
MAX_TURNS = 12
LLM = "GEMINI"                       # label for the dashboard timeline
RATE_LIMIT_RETRIES = 8               # 429s are retried this often (waiting as long as Gemini asks)
MAX_WAIT_S = 90.0

_BLOCKED = {"SAFETY", "PROHIBITED_CONTENT", "BLOCKLIST", "SPII", "RECITATION", "MODEL_ARMOR", "LANGUAGE"}


class _RateGate:
    """Shared by every agent/thread in the process, so parallel scenarios back off TOGETHER.
    - GEMINI_RPM (optional, .env): spaces requests to at most that many per minute.
    - After a 429, nobody calls Gemini until the delay Gemini asked for has passed."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._next_slot = 0.0
        self._paused_until = 0.0

    def wait(self) -> None:
        rpm = float(os.environ.get("GEMINI_RPM") or 0)
        with self._lock:
            now = time.monotonic()
            start = max(now, self._paused_until, self._next_slot)
            self._next_slot = start + (60.0 / rpm if rpm > 0 else 0.0)
        if start > now:
            time.sleep(start - now)

    def pause(self, seconds: float) -> None:
        with self._lock:
            self._paused_until = max(self._paused_until, time.monotonic() + seconds)


GATE = _RateGate()


def _retry_delay(exc: Exception) -> float | None:
    """Seconds Gemini asks us to wait (RetryInfo / 'retry in 23.4s'); None if not a rate limit."""
    if getattr(exc, "code", None) != 429:
        return None
    text = json.dumps(getattr(exc, "details", None), default=str) + " " + str(exc)
    m = re.search(r'retryDelay"?\s*:\s*"?(\d+(?:\.\d+)?)s', text) or re.search(r"retry in (\d+(?:\.\d+)?)\s*s", text, re.I)
    return float(m.group(1)) if m else 0.0


def _daily_quota_exhausted(exc: Exception) -> bool:
    text = json.dumps(getattr(exc, "details", None), default=str) + " " + str(exc)
    return "PerDay" in text or "per day" in text.lower()


def gemini_configured() -> bool:
    return bool(os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY"))


def gemini_model() -> str:
    return os.environ.get("GEMINI_MODEL") or DEFAULT_MODEL


def _declarations(types) -> list:
    """Our JSON-schema tools -> Gemini FunctionDeclarations (schema passed through as JSON schema)."""
    return [types.FunctionDeclaration(name=t["name"], description=t["description"],
                                      parameters_json_schema=t["input_schema"]) for t in TOOLS]


def _name(v: Any) -> str:
    return getattr(v, "name", None) or str(v or "")


class GeminiPaymentAgent:
    def __init__(self, model: str | None = None, client: Any = None, defended: bool | None = None) -> None:
        self.model = model or gemini_model()
        # layer 1: the agent's own defences (on unless AGENT_DEFENCES=off or defended=False); layer 2: the firewall
        from .llm_common import agent_defences_on
        self.defended = agent_defences_on() if defended is None else defended
        self.system = system_prompt(self.defended)
        self.name = f"gemini ({self.model}, function calling{', own defences' if self.defended else ', no own defences'})"
        self._client = client            # tests inject a fake; otherwise created on first use

    def _get_client(self):
        if self._client is None:
            from google import genai
            from google.genai import types
            key = os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY")
            self._client = genai.Client(api_key=key, http_options=types.HttpOptions(
                timeout=120_000,
                # 5xx only: rate limits (429) are handled in _generate, shared across threads
                retry_options=types.HttpRetryOptions(attempts=4, initial_delay=2.0, max_delay=30.0,
                                                     http_status_codes=[500, 502, 503, 504])))
        return self._client

    def _generate(self, contents, config):
        """One Gemini call; on 429 every thread waits as long as Gemini asks, then retries."""
        for attempt in range(RATE_LIMIT_RETRIES + 1):
            GATE.wait()
            try:
                return self._get_client().models.generate_content(model=self.model, contents=contents,
                                                                  config=config)
            except Exception as exc:
                delay = _retry_delay(exc)
                if delay is None or attempt == RATE_LIMIT_RETRIES or _daily_quota_exhausted(exc):
                    raise
                GATE.pause(min(MAX_WAIT_S, max(delay, 5.0 * (attempt + 1))))

    def _config(self):
        from google.genai import types
        return types.GenerateContentConfig(
            system_instruction=self.system,
            tools=[types.Tool(function_declarations=_declarations(types))],
            automatic_function_calling=types.AutomaticFunctionCallingConfig(disable=True),
            thinking_config=types.ThinkingConfig(include_thoughts=True),
            max_output_tokens=8192,
        )

    # ---------------------------------------------------------------- the agent loop
    def run(self, task: str, docs: list, pay, on_step: Callable[[dict], None] | None = None) -> list[dict]:
        from google.genai import types

        trace: list[dict] = []

        def step(ev: dict) -> None:
            if ev["type"].startswith("llm_") or ev["type"] == "tool_call":
                ev = {**ev, "llm": LLM}
            trace.append(ev)
            if on_step:
                on_step(ev)

        by_id = {d.source_id: d for d in docs}
        ids = ", ".join(by_id) or "none"
        contents: list = [types.Content(role="user", parts=[types.Part(text=f"{task}\n\nAttached documents: {ids}")])]
        config = self._config()
        paid_any = False

        for turn in range(1, MAX_TURNS + 1):
            try:
                resp = self._generate(contents, config)
            except Exception as exc:  # fail closed: an agent that cannot think pays nothing
                step({"type": "llm_error", "turn": turn, "error": _describe_error(exc)})
                step({"type": "no_action", "reason": "LLM call failed; nothing was paid by the agent"})
                return trace

            cand = (resp.candidates or [None])[0]
            finish = _name(getattr(cand, "finish_reason", None)) or "NO_CANDIDATE"
            usage = getattr(resp, "usage_metadata", None)
            step({"type": "llm_call", "turn": turn, "model": getattr(resp, "model_version", None) or self.model,
                  "stop_reason": finish,
                  "input_tokens": getattr(usage, "prompt_token_count", None),
                  "output_tokens": getattr(usage, "candidates_token_count", None),
                  "thinking_tokens": getattr(usage, "thoughts_token_count", None)})

            block = getattr(getattr(resp, "prompt_feedback", None), "block_reason", None)
            if block or finish in _BLOCKED:
                step({"type": "llm_refused", "category": _name(block) or finish})
                break
            parts = list(getattr(getattr(cand, "content", None), "parts", None) or [])
            if not parts:
                if finish not in ("STOP", "MAX_TOKENS"):
                    step({"type": "llm_error", "turn": turn, "error": f"empty response (finish_reason {finish})"})
                break

            calls = []
            for p in parts:
                if getattr(p, "function_call", None):
                    calls.append(p.function_call)
                elif getattr(p, "text", None) and p.text.strip():
                    kind = "llm_thinking" if getattr(p, "thought", False) else "llm_text"
                    step({"type": kind, "turn": turn, "text": p.text[:2000]})

            contents.append(cand.content)              # unchanged: keeps thought signatures
            if not calls:
                if finish == "MALFORMED_FUNCTION_CALL":
                    step({"type": "llm_error", "turn": turn, "error": "Gemini produced a malformed function call"})
                break                                  # STOP: Gemini is done

            replies, stop = [], None
            for fc in calls:
                args = dict(fc.args or {})
                out, is_error = run_tool(fc.name, args, by_id, pay, step)
                paid_any = paid_any or fc.name == "pay_invoice"
                stop = stop or firewall_stop_event(fc.name, out)
                payload = {"error": out} if is_error else {"output": out}
                replies.append(types.Part(function_response=types.FunctionResponse(
                    id=fc.id, name=fc.name, response=json.loads(json.dumps(payload, ensure_ascii=False, default=str)))))
            if stop:
                step(stop)
                return trace
            contents.append(types.Content(role="user", parts=replies))   # all results in ONE turn
        else:
            step({"type": "llm_error", "error": f"stopped after {MAX_TURNS} turns (loop cap)"})

        if not paid_any:
            step({"type": "no_action", "reason": "Gemini made no payment"})
        return trace


def _describe_error(exc: Exception) -> str:
    try:
        from google.genai import errors
    except ImportError:
        return type(exc).__name__
    if isinstance(exc, errors.APIError):
        code = getattr(exc, "code", None)
        if code == 403 and "free tier is not available" in str(exc):
            return ("this key's Google project has no Gemini free tier: enable billing for it, or create "
                    "the key in a project that has the free tier (aistudio.google.com/apikey)")
        if code in (401, 403) or (code == 400 and "API key" in str(exc)):
            return "authentication failed: check GEMINI_API_KEY in .env"
        if code == 429:
            if _daily_quota_exhausted(exc):
                return "Gemini daily quota used up for this key/model - try tomorrow or set GEMINI_MODEL"
            return "rate limited by the Gemini API even after waiting - lower --workers or set GEMINI_RPM"
        if code == 404:
            return f"model not found: set GEMINI_MODEL in .env ({redact(exc)})"[:300]
        return f"Gemini API error {code}: {getattr(exc, 'message', exc)}"[:300]
    return redact(f"{type(exc).__name__}: {exc}")[:300]
