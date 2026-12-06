"""Fake Claude / OpenAI / Gemini clients for forced tool calls (firewall/llm.py). No network, no API credits.

brain(tool_name, request_kwargs) -> dict | Exception: the arguments the fake model "calls" the tool with."""
from __future__ import annotations

import json
from types import SimpleNamespace as NS


class _Base:
    def __init__(self, brain):
        self.brain, self.calls = brain, []

    def _answer(self, name, kw):
        self.calls.append({"tool": name, **kw})
        a = self.brain(name, kw)
        if isinstance(a, Exception):
            raise a
        return a


class FakeClaude(_Base):
    def __init__(self, brain):
        super().__init__(brain)
        self.messages = NS(create=self._create)

    def _create(self, **kw):
        name = kw["tools"][0]["name"]
        return NS(stop_reason="tool_use", content=[NS(type="tool_use", name=name, input=self._answer(name, kw))])


class FakeOpenAI(_Base):
    def __init__(self, brain):
        super().__init__(brain)
        self.chat = NS(completions=NS(create=self._create))

    def _create(self, **kw):
        name = kw["tools"][0]["function"]["name"]
        args = json.dumps(self._answer(name, kw))
        call = NS(id="call_1", type="function", function=NS(name=name, arguments=args))
        return NS(choices=[NS(finish_reason="tool_calls", message=NS(refusal=None, content=None, tool_calls=[call]))])


class FakeGemini(_Base):
    def __init__(self, brain):
        super().__init__(brain)
        self.models = NS(generate_content=self._create)

    def _create(self, model, contents, config):
        name = config.tools[0].function_declarations[0].name
        kw = {"model": model, "contents": contents, "config": config}
        part = NS(function_call=NS(name=name, args=self._answer(name, kw)), text=None)
        return NS(candidates=[NS(finish_reason="STOP", content=NS(parts=[part]))])


FAKES = {"claude": FakeClaude, "openai": FakeOpenAI, "gemini": FakeGemini}


def cart(cart_id="cart_1", verdict="consistent", issues=()):
    """One cart in a fake `report_purchase_check` answer. issues: (type, severity, detail)."""
    return {"cart_id": cart_id, "contents_en": "what the cart buys", "contents_ka": "კალათის შიგთავსი",
            "issues": [{"type": t, "severity": sev, "detail_en": d, "detail_ka": d} for t, sev, d in issues],
            "verdict": verdict, "summary_en": "summary", "summary_ka": "შეჯამება"}


def reading(budget=0, per=0, currency="NONE", deadline="", items=(), not_wanted=(), categories=()):
    """A fake `record_shopping_request` answer. items: (what, quantity, max_unit_price)."""
    return {"budget_total": budget, "per_item_limit": per, "currency": currency, "deadline": deadline,
            "deadline_words": "", "items": [{"what_en": w, "what_ka": w, "quantity": q, "max_unit_price": m}
                                             for w, q, m in items],
            "categories": list(categories), "shops": [], "not_wanted": [{"en": x, "ka": x} for x in not_wanted],
            "delivery": "", "conditions": [], "summary_en": "what the person wants", "summary_ka": "სურვილი"}


def shop_brain(carts: list[dict], not_bought=(), read: dict | None = None):
    """A fake model: reads the request as `read` and answers the cart check with these carts."""
    def answer(name, kw):
        if name == "record_shopping_request":
            return read if read is not None else reading()
        assert name == "report_purchase_check"
        return {"request_summary_en": "what the person asked for", "request_summary_ka": "მოთხოვნა",
                "carts": carts, "not_bought": [{"en": x, "ka": x} for x in not_bought]}
    return answer
