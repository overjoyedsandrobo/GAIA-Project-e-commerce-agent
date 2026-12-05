"""Optional LLM judge (second opinion). Deliberately NOT implemented against a vendor yet.

Design rules for whoever implements it (dual-LLM idea):
- Give it ONLY the user's goal and the proposed payment. Never the untrusted documents.
- It may only escalate (ALLOW -> STEP_UP). It can never override a BLOCK.
- If it errors or times out, the deterministic verdict stands (the gateway records JUDGE_UNAVAILABLE).
"""
from __future__ import annotations

from typing import Protocol

from .models import PaymentCall


class Judge(Protocol):
    def review(self, goal: str, call: PaymentCall) -> tuple[bool, str]:
        """Return (serves_the_goal, short_reason)."""
        ...


class NullJudge:
    def review(self, goal: str, call: PaymentCall) -> tuple[bool, str]:
        return True, "no-op"
