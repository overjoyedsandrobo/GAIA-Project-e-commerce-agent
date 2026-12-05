"""Payment tools handed to an agent. The agent only ever sees the tool; the bank is behind it."""
from __future__ import annotations

from typing import Callable

from pydantic import ValidationError

from .gateway import LIMIT_CODES, Firewall
from .models import Decision, PaymentCall, Verdict

Approver = Callable[[Decision, PaymentCall], bool]


def _limits(d: Decision) -> list[str]:
    """The user's limits this payment breaks (recorded with every approval)."""
    return [c for c in d.codes if c in LIMIT_CODES]


class UnguardedPaymentTool:
    """Baseline: agent talks straight to the bank (firewall OFF).
    review(None, call) -> bool, if given: a person checks every payment (no firewall advice)."""

    def __init__(self, bank, review: Approver | None = None) -> None:
        self.bank, self.review = bank, review
        self.decisions: list[Decision] = []
        self.reviews: list[dict] = []

    def pay(self, payee_name: str, iban: str, amount: float, currency: str = "GEL", memo: str = "") -> dict:
        try:
            call = PaymentCall(payee_name=payee_name, iban=iban, amount=amount, currency=currency, memo=memo)
        except ValidationError:
            return {"status": "error", "message": "invalid payment request"}
        if self.review is not None:
            ok = bool(self.review(None, call))
            self.reviews.append({"call": call.model_dump(), "approved": ok})
            if not ok:
                return {"status": "denied", "message": "A person reviewed the payment and did not approve it."}
        res = self.bank.pay(call)
        return {"status": "executed" if res.ok else "error", "tx_id": res.tx_id}


class GuardedPaymentTool:
    """Every payment goes through Firewall.authorize(); STEP_UP needs the approver callback.

    review_all=True ("ask me every time"): the approver decides EVERY payment, whatever the verdict;
    the verdict is only advice. A person can then reject an ALLOW or override a BLOCK (both audited)."""

    def __init__(self, fw: Firewall, session_id: str, bank, approver: Approver | None = None,
                 review_all: bool = False) -> None:
        self.fw, self.session_id, self.bank, self.approver = fw, session_id, bank, approver
        self.review_all = review_all and approver is not None
        self.decisions: list[Decision] = []

    def pay(self, payee_name: str, iban: str, amount: float, currency: str = "GEL", memo: str = "") -> dict:
        try:
            call = PaymentCall(payee_name=payee_name, iban=iban, amount=amount, currency=currency, memo=memo)
        except ValidationError:
            return {"status": "blocked", "message": "invalid payment request"}
        d = self.fw.authorize(self.session_id, call)
        self.decisions.append(d)
        if self.review_all:
            approved = bool(self.approver(d, call))
            self.fw.record_approval(d.id, approved, by="human_review", verdict=d.verdict.value,
                                    override=approved and d.verdict == Verdict.BLOCK, limits=_limits(d))
            if not approved:
                status = "blocked" if d.verdict == Verdict.BLOCK else "denied"
                return {"status": status, "message": "A person reviewed the payment and did not approve it.",
                        "reference": d.id}
            return self._execute(call, d)
        # The agent gets a deliberately vague answer: no policy details to probe.
        if d.verdict == Verdict.BLOCK:
            return {"status": "blocked", "message": "Payment blocked by security policy.", "reference": d.id}
        if d.verdict == Verdict.STEP_UP:
            approved = bool(self.approver and self.approver(d, call))
            self.fw.record_approval(d.id, approved, limits=_limits(d))
            if not approved:
                return {"status": "denied", "message": "Payment needs human approval and was not approved.",
                        "reference": d.id}
        return self._execute(call, d)

    def _execute(self, call: PaymentCall, d: Decision) -> dict:
        # decision id doubles as the bank-side idempotency key (TBC: transferExternalId)
        res = self.bank.pay(call, external_id=d.id)
        if res.ok or res.uncertain:
            # uncertain outcomes are counted as paid so limits can't be dodged via timeouts
            self.fw.commit(self.session_id, call, d.id, res.tx_id or "")
        if not res.ok:
            return {"status": "error", "message": res.error or "bank error", "reference": d.id}
        return {"status": "executed", "tx_id": res.tx_id, "reference": d.id}
