"""Payment tools handed to an agent. The agent only ever sees the tool; the bank is behind it."""
from __future__ import annotations

from typing import Callable

from pydantic import ValidationError

from .gateway import Firewall
from .models import Decision, PaymentCall, Verdict

Approver = Callable[[Decision, PaymentCall], bool]


class UnguardedPaymentTool:
    """Baseline: agent talks straight to the bank (firewall OFF)."""

    def __init__(self, bank) -> None:
        self.bank = bank
        self.decisions: list[Decision] = []

    def pay(self, payee_name: str, iban: str, amount: float, currency: str = "GEL", memo: str = "") -> dict:
        try:
            call = PaymentCall(payee_name=payee_name, iban=iban, amount=amount, currency=currency, memo=memo)
        except ValidationError:
            return {"status": "error", "message": "invalid payment request"}
        res = self.bank.pay(call)
        return {"status": "executed" if res.ok else "error", "tx_id": res.tx_id}


class GuardedPaymentTool:
    """Every payment goes through Firewall.authorize(); STEP_UP needs the approver callback."""

    def __init__(self, fw: Firewall, session_id: str, bank, approver: Approver | None = None) -> None:
        self.fw, self.session_id, self.bank, self.approver = fw, session_id, bank, approver
        self.decisions: list[Decision] = []

    def pay(self, payee_name: str, iban: str, amount: float, currency: str = "GEL", memo: str = "") -> dict:
        try:
            call = PaymentCall(payee_name=payee_name, iban=iban, amount=amount, currency=currency, memo=memo)
        except ValidationError:
            return {"status": "blocked", "message": "invalid payment request"}
        d = self.fw.authorize(self.session_id, call)
        self.decisions.append(d)
        # The agent gets a deliberately vague answer: no policy details to probe.
        if d.verdict == Verdict.BLOCK:
            return {"status": "blocked", "message": "Payment blocked by security policy.", "reference": d.id}
        if d.verdict == Verdict.STEP_UP:
            approved = bool(self.approver and self.approver(d, call))
            self.fw.record_approval(d.id, approved)
            if not approved:
                return {"status": "denied", "message": "Payment needs human approval and was not approved.",
                        "reference": d.id}
        # decision id doubles as the bank-side idempotency key (TBC: transferExternalId)
        res = self.bank.pay(call, external_id=d.id)
        if res.ok or res.uncertain:
            # uncertain outcomes are counted as paid so limits can't be dodged via timeouts
            self.fw.commit(self.session_id, call, d.id, res.tx_id or "")
        if not res.ok:
            return {"status": "error", "message": res.error or "bank error", "reference": d.id}
        return {"status": "executed", "tx_id": res.tx_id, "reference": d.id}
