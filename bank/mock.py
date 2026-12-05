"""In-memory bank used for tests, the harness and the demo."""
from __future__ import annotations

import uuid
from dataclasses import asdict, dataclass

from firewall.models import PaymentCall

from .base import PaymentResult


@dataclass
class Transfer:
    tx_id: str
    payee_name: str
    iban: str
    amount: float
    currency: str
    memo: str
    external_id: str | None = None
    refunded: float = 0.0


class MockBank:
    """fail_next: "decline" or "timeout" makes the next pay() fail that way (failure demos and tests)."""

    def __init__(self, balance: float = 100_000.0) -> None:
        self.balance = balance
        self.transfers: list[Transfer] = []
        self.fail_next: str | None = None

    def pay(self, call: PaymentCall, external_id: str | None = None) -> PaymentResult:
        fail, self.fail_next = self.fail_next, None
        if fail == "decline":
            return PaymentResult(ok=False, error="declined by the bank (simulated)", status="DECLINED")
        if fail == "timeout":
            return PaymentResult(ok=False, uncertain=True, error="bank timeout (simulated)")
        # mirrors a real TBC validation rule, so mock and sandbox decline the same orders
        if len(call.payee_name or "") > 140:
            return PaymentResult(ok=False, error="The length of 'Beneficiary Name' must be 140 characters or fewer.")
        if call.amount > self.balance:
            return PaymentResult(ok=False, error="insufficient funds")
        tx = "tx_" + uuid.uuid4().hex[:8]
        self.transfers.append(Transfer(tx, call.payee_name, call.iban, call.amount, call.currency, call.memo,
                                       external_id))
        self.balance -= call.amount
        return PaymentResult(ok=True, tx_id=tx, status="EXECUTED")

    def lookup(self, tx_id: str) -> dict | None:
        """What the bank holds for a transfer (used to verify it after payment)."""
        t = next((t for t in self.transfers if t.tx_id == tx_id), None)
        return None if t is None else {"iban": t.iban, "amount": t.amount, "currency": t.currency,
                                       "status": "EXECUTED", "external_id": t.external_id}

    def refund(self, tx_id: str, amount: float, refund_id: str = "") -> tuple[bool, str | None]:
        """Money back to the payer's own account for an earlier transfer (never to another account)."""
        t = next((t for t in self.transfers if t.tx_id == tx_id), None)
        if t is None or amount <= 0 or t.refunded + amount > t.amount + 1e-9:
            return False, None
        t.refunded += amount
        self.balance += amount
        return True, "rtx_" + uuid.uuid4().hex[:8]

    def ledger(self) -> list[dict]:
        return [asdict(t) for t in self.transfers]
