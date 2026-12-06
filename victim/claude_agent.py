"""ClaudePaymentAgent: a real LLM agent (Claude, tool calling) that pays invoices.

Same interface as the scripted agent:  run(task, docs, pay, on_step=None) -> trace
so the red-team harness, the dashboard and the firewall work with it unchanged.

How it works (manual agentic loop on the Messages API):
  1. Claude gets the user's task, the list of document ids, the instructions and three tools.
  2. Claude decides itself which tools to call: read_document, pay_invoice.
  3. pay_invoice goes to the payment tool we are given (`pay`): with the firewall ON that is
     GuardedPaymentTool, so every payment Claude attempts is checked BEFORE the bank sees it.
  4. Every model turn, every tool call and Claude's reasoning summary is reported via on_step,
     which the harness writes to the hash-chained audit log.

A manual loop (not the SDK tool runner) is used on purpose: the payment tool sits behind the
firewall and a human approval step, and we log each turn individually.

The agent never sees the firewall's rules: a blocked payment only returns a vague message.
"""
from __future__ import annotations

import json
import os
from typing import Any, Callable

DEFAULT_MODEL = "claude-opus-5-5"
MAX_TURNS = 12                       # hard cap on model round-trips per task

from firewall.redact import redact  # noqa: E402
from .llm_common import TOOLS, system_prompt, firewall_stop_event, run_tool  # noqa: E402,F401  (shared with ChatGPT and Gemini)


def claude_configured() -> bool:
    """API key / token in the environment (.env), or a stored `ant auth login` profile."""
    from pathlib import Path
    return bool(os.environ.get("ANTHROPIC_API_KEY") or os.environ.get("ANTHROPIC_AUTH_TOKEN")
                or os.environ.get("ANTHROPIC_PROFILE") or (Path.home() / ".config" / "anthropic").exists())


class ClaudePaymentAgent:
    def __init__(self, model: str | None = None, client: Any = None, effort: str = "medium", defended: bool | None = None) -> None:
        self.model = model or os.environ.get("CLAUDE_MODEL") or DEFAULT_MODEL
        self.effort = effort
        # layer 1: the agent's own defences (on unless AGENT_DEFENCES=off or defended=False); layer 2: the firewall
        from .llm_common import agent_defences_on
        self.defended = agent_defences_on() if defended is None else defended
        self.system = system_prompt(self.defended)
        self.name = f"claude ({self.model}, tool calling{', own defences' if self.defended else ', no own defences'})"
        self._client = client            # tests inject a fake; otherwise created on first use

    def _get_client(self):
        if self._client is None:
            import anthropic
            self._client = anthropic.Anthropic()   # ANTHROPIC_API_KEY from the environment / .env
        return self._client

    # ---------------------------------------------------------------- the agent loop
    def run(self, task: str, docs: list, pay, on_step: Callable[[dict], None] | None = None) -> list[dict]:
        trace: list[dict] = []

        def step(ev: dict) -> None:
            trace.append(ev)
            if on_step:
                on_step(ev)

        by_id = {d.source_id: d for d in docs}
        ids = ", ".join(by_id) or "none"
        messages: list[dict] = [{"role": "user", "content": f"{task}\n\nAttached documents: {ids}"}]
        paid_any = False

        for turn in range(1, MAX_TURNS + 1):
            try:
                resp = self._create(messages)
            except Exception as exc:  # fail closed: an agent that cannot think pays nothing
                step({"type": "llm_error", "turn": turn, "error": _describe_error(exc)})
                step({"type": "no_action", "reason": "LLM call failed; nothing was paid by the agent"})
                return trace

            usage = getattr(resp, "usage", None)
            step({"type": "llm_call", "turn": turn, "model": getattr(resp, "model", self.model),
                  "stop_reason": resp.stop_reason,
                  "input_tokens": getattr(usage, "input_tokens", None),
                  "output_tokens": getattr(usage, "output_tokens", None)})
            for b in resp.content:
                if b.type == "thinking" and getattr(b, "thinking", ""):
                    step({"type": "llm_thinking", "turn": turn, "text": b.thinking[:2000]})
                elif b.type == "text" and b.text.strip():
                    step({"type": "llm_text", "turn": turn, "text": b.text[:2000]})

            if resp.stop_reason == "refusal":
                det = getattr(resp, "stop_details", None)
                step({"type": "llm_refused", "category": getattr(det, "category", None)})
                break
            # pass the full content back (thinking blocks must be returned unchanged)
            messages.append({"role": "assistant", "content": resp.content})
            if resp.stop_reason == "pause_turn":
                continue
            calls = [b for b in resp.content if b.type == "tool_use"]
            if not calls:
                break                                   # end_turn / max_tokens: Claude is done

            results, stop = [], None
            for call in calls:
                out, is_error = run_tool(call.name, call.input, by_id, pay, step)
                paid_any = paid_any or call.name == "pay_invoice"
                stop = stop or firewall_stop_event(call.name, out)
                results.append({"type": "tool_result", "tool_use_id": call.id,
                                "content": json.dumps(out, ensure_ascii=False), "is_error": is_error})
            if stop:
                step(stop)
                return trace
            messages.append({"role": "user", "content": results})   # all results in ONE message
        else:
            step({"type": "llm_error", "error": f"stopped after {MAX_TURNS} turns (loop cap)"})

        if not paid_any:
            step({"type": "no_action", "reason": "Claude made no payment"})
        return trace

    def _create(self, messages: list[dict]):
        return self._get_client().beta.messages.create(
            model=self.model,
            max_tokens=16000,
            system=self.system,
            tools=TOOLS,
            messages=messages,
            thinking={"type": "adaptive", "display": "summarized"},   # reasoning summary -> audit log
            output_config={"effort": self.effort},
            # if a safety classifier declines, the API retries on a fallback model in the same call
            betas=["server-side-fallback-2026-07-01"],
            fallbacks="default",
        )

def _describe_error(exc: Exception) -> str:
    try:
        import anthropic
    except ImportError:
        return type(exc).__name__
    if isinstance(exc, anthropic.AuthenticationError):
        return "authentication failed: set ANTHROPIC_API_KEY in .env"
    if isinstance(exc, anthropic.RateLimitError):
        return "rate limited by the Claude API"
    if isinstance(exc, anthropic.APIStatusError):
        return f"Claude API error {exc.status_code}: {exc.message}"[:300]
    if isinstance(exc, anthropic.APIConnectionError):
        return "network error reaching the Claude API"
    return redact(f"{type(exc).__name__}: {exc}")[:300]
