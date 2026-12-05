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


class MockBank:
    def __init__(self, balance: float = 100_000.0) -> None:
        self.balance = balance
        self.transfers: list[Transfer] = []

    def pay(self, call: PaymentCall) -> PaymentResult:
        if call.amount > self.balance:
            return PaymentResult(ok=False, error="insufficient funds")
        tx = "tx_" + uuid.uuid4().hex[:8]
        self.transfers.append(Transfer(tx, call.payee_name, call.iban, call.amount, call.currency, call.memo))
        self.balance -= call.amount
        return PaymentResult(ok=True, tx_id=tx)

    def ledger(self) -> list[dict]:
        return [asdict(t) for t in self.transfers]
