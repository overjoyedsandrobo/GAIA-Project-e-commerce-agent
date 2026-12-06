"""One forced tool call to Claude, ChatGPT (OpenAI) or Gemini: the model must answer by calling the one tool it is
given, so its answer is structured data (the tool's arguments), never free text that we would have to parse.

A company picks the provider it has a key for:
  claude   ANTHROPIC_API_KEY (or `ant auth login`)   model: CLAUDE_MODEL, default claude-opus-5-5
  openai   OPENAI_API_KEY                            model: OPENAI_MODEL, default gpt-5.6-sol
  gemini   GEMINI_API_KEY / GOOGLE_API_KEY           model: GEMINI_MODEL, default gemini-3.5-flash-lite

call_tool(...) returns the tool's arguments as a dict, or raises. Callers fail safe on any exception.
"""
from __future__ import annotations

import json
import os
from typing import Any

PROVIDERS = ("claude", "openai", "gemini")
LABELS = {"claude": "Claude", "openai": "ChatGPT", "gemini": "Gemini"}


def configured(provider: str) -> bool:
    if provider == "claude":
        from victim.claude_agent import claude_configured
        return claude_configured()
    if provider == "openai":
        from victim.openai_agent import openai_configured
        return openai_configured()
    if provider == "gemini":
        from victim.gemini_agent import gemini_configured
        return gemini_configured()
    return False


def default_model(provider: str) -> str:
    if provider == "claude":
        from victim.claude_agent import DEFAULT_MODEL
        return os.environ.get("CLAUDE_MODEL") or DEFAULT_MODEL
    if provider == "openai":
        from victim.openai_agent import openai_model
        return openai_model()
    if provider == "gemini":
        from victim.gemini_agent import gemini_model
        return gemini_model()
    return ""


def pick_provider(want: str | None = None) -> str:
    """claude | openai | gemini | off. `want` (from the page) wins over env SHOP_AI_CHECK; auto = first configured."""
    w = (want or "auto").lower()
    if w == "auto":
        w = (os.environ.get("SHOP_AI_CHECK") or "auto").lower()
    if w in ("off", "none", "0", "false"):
        return "off"
    if w == "chatgpt":
        w = "openai"
    if w in PROVIDERS:
        return w if configured(w) else "off"
    return next((p for p in PROVIDERS if configured(p)), "off")


def available(model_env: str = "SHOP_AI_MODEL") -> dict:
    return {p: {"configured": configured(p), "model": os.environ.get(model_env) or default_model(p),
                "label": LABELS[p]} for p in PROVIDERS}


def make_client(provider: str) -> Any:
    if provider == "claude":
        import anthropic
        return anthropic.Anthropic()
    if provider == "openai":
        import openai
        return openai.OpenAI(timeout=120, max_retries=4)
    if provider == "gemini":
        from google import genai
        return genai.Client(api_key=os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY"))
    raise ValueError(f"unknown provider {provider!r}")


def call_tool(provider: str, client: Any, model: str, system: str, prompt: str, tool: dict,
              max_tokens: int = 6000) -> dict:
    """tool = {"name", "description", "schema"}. Forces the model to call it; returns its arguments."""
    if provider == "claude":
        return _claude(client, model, system, prompt, tool, max_tokens)
    if provider == "openai":
        return _openai(client, model, system, prompt, tool, max_tokens)
    if provider == "gemini":
        return _gemini(client, model, system, prompt, tool, max_tokens)
    raise ValueError(f"unknown provider {provider!r}")


def _obj(d: Any) -> dict:
    if isinstance(d, str):
        d = json.loads(d)
    if not isinstance(d, dict):
        raise ValueError("the tool call's arguments are not a JSON object")
    return d


def _claude(client, model, system, prompt, tool, max_tokens) -> dict:
    resp = client.messages.create(
        model=model, max_tokens=max_tokens, system=system,
        messages=[{"role": "user", "content": prompt}],
        tools=[{"name": tool["name"], "description": tool["description"], "input_schema": tool["schema"]}],
        tool_choice={"type": "tool", "name": tool["name"]},
        output_config={"effort": "low"})
    if resp.stop_reason == "refusal":
        raise RuntimeError("model refused")
    if resp.stop_reason == "max_tokens":
        raise RuntimeError("answer cut off (max_tokens)")
    use = next((b for b in resp.content if b.type == "tool_use" and b.name == tool["name"]), None)
    if use is None:
        raise RuntimeError("the model did not call the tool")
    return _obj(use.input)


def _openai(client, model, system, prompt, tool, max_tokens) -> dict:
    resp = client.chat.completions.create(
        model=model, max_completion_tokens=max_tokens,
        messages=[{"role": "system", "content": system}, {"role": "user", "content": prompt}],
        tools=[{"type": "function", "function": {"name": tool["name"], "description": tool["description"],
                                                 "parameters": tool["schema"], "strict": True}}],
        tool_choice={"type": "function", "function": {"name": tool["name"]}})
    choice = resp.choices[0]
    if getattr(choice.message, "refusal", None) or choice.finish_reason == "content_filter":
        raise RuntimeError("model refused")
    if choice.finish_reason == "length":
        raise RuntimeError("answer cut off (length)")
    call = next((c for c in (choice.message.tool_calls or []) if c.function.name == tool["name"]), None)
    if call is None:
        raise RuntimeError("the model did not call the tool")
    return _obj(call.function.arguments)


def _gemini(client, model, system, prompt, tool, max_tokens) -> dict:
    from google.genai import types

    from victim.gemini_agent import GATE, _daily_quota_exhausted, _retry_delay
    config = types.GenerateContentConfig(
        system_instruction=system, max_output_tokens=max_tokens,
        tools=[types.Tool(function_declarations=[types.FunctionDeclaration(
            name=tool["name"], description=tool["description"], parameters_json_schema=tool["schema"])])],
        tool_config=types.ToolConfig(function_calling_config=types.FunctionCallingConfig(
            mode="ANY", allowed_function_names=[tool["name"]])),
        automatic_function_calling=types.AutomaticFunctionCallingConfig(disable=True))
    last: Exception | None = None
    for attempt in range(4):
        GATE.wait()                                 # shares the Gemini rate limit with the Gemini agent
        try:
            resp = client.models.generate_content(model=model, contents=prompt, config=config)
        except Exception as exc:  # noqa: BLE001
            delay = _retry_delay(exc)
            if delay is None and isinstance(getattr(exc, "code", None), int) and exc.code >= 500:
                delay = 3.0 * (attempt + 1)         # Gemini overloaded / internal error: short back-off
            if delay is None or _daily_quota_exhausted(exc) or attempt == 3:
                raise
            GATE.pause(min(60.0, max(delay, 5.0)))  # per-minute limit: wait as long as Gemini asks
            last = exc
            continue
        cand = (resp.candidates or [None])[0]
        parts = list(getattr(getattr(cand, "content", None), "parts", None) or [])
        fc = next((p.function_call for p in parts if getattr(p, "function_call", None)
                   and p.function_call.name == tool["name"]), None)
        if fc is not None:
            return _obj(dict(fc.args or {}))
        last = RuntimeError(f"no tool call (finish_reason {getattr(cand, 'finish_reason', None)})")
    raise last or RuntimeError("no answer")


def why(exc: Exception, provider: str) -> tuple[str, str]:
    """A plain reason for the client page."""
    text = str(exc)
    name = LABELS.get(provider, provider)
    if "PerDay" in text or "per day" in text.lower() or "insufficient_quota" in text:
        return (f"{name}'s quota for this key is used up (try again later, or choose another AI).",
                f"{name}-ის ლიმიტი ამ გასაღებზე ამოიწურა (სცადეთ მოგვიანებით, ან აირჩიეთ სხვა AI).")
    if getattr(exc, "code", None) == 429 or getattr(exc, "status_code", None) == 429:
        return (f"{name} is busy (rate limit); try again in a minute.",
                f"{name} გადატვირთულია (ლიმიტი); სცადეთ ერთ წუთში.")
    if getattr(exc, "status_code", None) in (401, 403) or getattr(exc, "code", None) in (401, 403):
        return (f"{name} rejected the API key: check it in .env.", f"{name}-მა API გასაღები უარყო: შეამოწმეთ .env.")
    return (f"{name} could not do the check ({type(exc).__name__}).",
            f"{name}-მა შემოწმება ვერ შეასრულა ({type(exc).__name__}).")
