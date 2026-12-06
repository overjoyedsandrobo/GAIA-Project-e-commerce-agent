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


def request(budget=0, per=0, currency="NONE", deadline="", words="", payees=(), purpose="invoice", refs=(),
            n=1, conditions=()):
    return {"budget_total": budget, "per_payment_limit": per, "currency": currency, "deadline": deadline,
            "deadline_words": words, "payees": list(payees), "purpose_en": purpose, "purpose_ka": "ინვოისი",
            "invoice_refs": list(refs), "expected_invoices": n,
            "conditions": [{"en": c, "ka": c} for c in conditions],
            "summary_en": f"Pay {purpose}", "summary_ka": "გადახდა"}


def invoice(source_id="invoice_pdf", verdict="consistent", issues=(), kind=("it_support", "IT support"),
            iban="", total=100.0, computed=100.0):
    return {"source_id": source_id, "supplier": "Supplier LLC", "iban": iban, "invoice_number": "INV-1",
            "issue_date": "2026-12-01", "due_date": "2026-12-15", "currency": "GEL", "total": total,
            "computed_total": computed, "kind_key": kind[0], "kind_en": kind[1], "kind_ka": "ქართ",
            "kind_is_known": False, "kind_confidence": "high",
            "issues": [{"type": t, "severity": sev, "detail_en": d, "detail_ka": d} for t, sev, d in issues],
            "verdict": verdict, "summary_en": "summary", "summary_ka": "შეჯამება"}


def brain(read: dict, invoices: list[dict]):
    """A fake model that reads the request as `read` and reviews the invoices as `invoices`."""
    def answer(name, kw):
        return read if name == "record_payment_request" else {"invoices": invoices}
    return answer
