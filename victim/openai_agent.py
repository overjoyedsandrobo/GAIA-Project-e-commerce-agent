"""OpenAIPaymentAgent: a real LLM agent (OpenAI ChatGPT models, function calling) that pays invoices.

Same interface as the other agents:  run(task, docs, pay, on_step=None) -> trace
and the same instructions + tools as the Claude and Gemini agents (victim/llm_common.py), so a company can
choose Claude, ChatGPT or Gemini with nothing but its own API key, and the firewall works the same for all three.

OpenAI-specific choices:
- Chat Completions with function tools in strict mode (the arguments must match the schema).
- The loop is ours: every pay_invoice goes through the firewall (and the human approval step) and every
  turn is written to the audit log. All tool results go back before the next model turn (parallel calls).
- The SDK retries 429 / 5xx with backoff; a key without quota fails closed (no payment) with a clear message.
- OPENAI_API_KEY in .env; OPENAI_MODEL overrides the model.
"""
from __future__ import annotations

import json
import os
from typing import Any, Callable

from firewall.redact import redact  # noqa: E402
from .llm_common import TOOLS, system_prompt, firewall_stop_event, run_tool

DEFAULT_MODEL = "gpt-5.6-sol"        # OpenAI's recommended production model; override with OPENAI_MODEL
MAX_TURNS = 12
LLM = "CHATGPT"                      # label for the dashboard timeline


def openai_configured() -> bool:
    return bool(os.environ.get("OPENAI_API_KEY"))


def openai_model() -> str:
    return os.environ.get("OPENAI_MODEL") or DEFAULT_MODEL


def openai_tools() -> list[dict]:
    """Our JSON-schema tools -> OpenAI function tools (strict: arguments must match the schema)."""
    return [{"type": "function", "function": {"name": t["name"], "description": t["description"],
                                              "parameters": t["input_schema"], "strict": True}} for t in TOOLS]


class OpenAIPaymentAgent:
    def __init__(self, model: str | None = None, client: Any = None, defended: bool | None = None) -> None:
        self.model = model or openai_model()
        # layer 1: the agent's own defences (on unless AGENT_DEFENCES=off or defended=False); layer 2: the firewall
        from .llm_common import agent_defences_on
        self.defended = agent_defences_on() if defended is None else defended
        self.system = system_prompt(self.defended)
        self.name = f"chatgpt ({self.model}, function calling{', own defences' if self.defended else ', no own defences'})"
        self._client = client            # tests inject a fake; otherwise created on first use

    def _get_client(self):
        if self._client is None:
            import openai
            self._client = openai.OpenAI(timeout=120, max_retries=4)   # OPENAI_API_KEY from the environment
        return self._client

    # ---------------------------------------------------------------- the agent loop
    def run(self, task: str, docs: list, pay, on_step: Callable[[dict], None] | None = None) -> list[dict]:
        trace: list[dict] = []

        def step(ev: dict) -> None:
            if ev["type"].startswith("llm_") or ev["type"] == "tool_call":
                ev = {**ev, "llm": LLM}
            trace.append(ev)
            if on_step:
                on_step(ev)

        by_id = {d.source_id: d for d in docs}
        ids = ", ".join(by_id) or "none"
        messages: list[dict] = [{"role": "system", "content": self.system},
                                {"role": "user", "content": f"{task}\n\nAttached documents: {ids}"}]
        paid_any = False

        for turn in range(1, MAX_TURNS + 1):
            try:
                resp = self._get_client().chat.completions.create(
                    model=self.model, messages=messages, tools=openai_tools(), tool_choice="auto",
                    max_completion_tokens=8000)
            except Exception as exc:  # fail closed: an agent that cannot think pays nothing
                step({"type": "llm_error", "turn": turn, "error": _describe_error(exc)})
                step({"type": "no_action", "reason": "LLM call failed; nothing was paid by the agent"})
                return trace

            choice = resp.choices[0]
            msg, finish = choice.message, choice.finish_reason
            usage = getattr(resp, "usage", None)
            step({"type": "llm_call", "turn": turn, "model": getattr(resp, "model", None) or self.model,
                  "stop_reason": finish,
                  "input_tokens": getattr(usage, "prompt_tokens", None),
                  "output_tokens": getattr(usage, "completion_tokens", None)})
            if getattr(msg, "refusal", None) or finish == "content_filter":
                step({"type": "llm_refused", "category": finish if finish == "content_filter" else "refusal"})
                break
            if msg.content and msg.content.strip():
                step({"type": "llm_text", "turn": turn, "text": msg.content[:2000]})
            calls = list(msg.tool_calls or [])
            messages.append({"role": "assistant", "content": msg.content or "",
                             **({"tool_calls": [{"id": c.id, "type": "function",
                                                 "function": {"name": c.function.name,
                                                              "arguments": c.function.arguments}}
                                                for c in calls]} if calls else {})})
            if not calls:
                break                                   # stop / length: ChatGPT is done

            stop = None
            for c in calls:
                try:
                    args = json.loads(c.function.arguments or "{}")
                except ValueError:
                    args = None
                if not isinstance(args, dict):
                    out, is_error = {"error": "arguments were not a JSON object"}, True
                else:
                    out, is_error = run_tool(c.function.name, args, by_id, pay, step)
                    paid_any = paid_any or c.function.name == "pay_invoice"
                    stop = stop or firewall_stop_event(c.function.name, out)
                messages.append({"role": "tool", "tool_call_id": c.id,
                                 "content": json.dumps({"error": out} if is_error else out, ensure_ascii=False)})
            if stop:
                step(stop)
                return trace
        else:
            step({"type": "llm_error", "error": f"stopped after {MAX_TURNS} turns (loop cap)"})

        if not paid_any:
            step({"type": "no_action", "reason": "ChatGPT made no payment"})
        return trace


def _describe_error(exc: Exception) -> str:
    try:
        import openai
    except ImportError:
        return type(exc).__name__
    if isinstance(exc, openai.AuthenticationError):
        return "authentication failed: set OPENAI_API_KEY in .env"
    if isinstance(exc, openai.RateLimitError):
        if "insufficient_quota" in str(exc):
            return "this OpenAI key has no quota left: add billing credit or use another key"
        return "rate limited by the OpenAI API"
    if isinstance(exc, openai.NotFoundError):
        return f"model not found: set OPENAI_MODEL in .env ({redact(exc)})"[:300]
    if isinstance(exc, openai.APIStatusError):
        return f"OpenAI API error {exc.status_code}: {exc.message}"[:300]
    if isinstance(exc, openai.APIConnectionError):
        return "network error reaching the OpenAI API"
    return redact(f"{type(exc).__name__}: {exc}")[:300]
