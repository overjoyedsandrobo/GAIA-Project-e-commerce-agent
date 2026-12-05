"""Bank adapter interface. The firewall never talks to a bank directly; adapters do."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from firewall.models import PaymentCall


@dataclass
class PaymentResult:
    ok: bool
    tx_id: str | None = None
    error: str | None = None


class BankAdapter(Protocol):
    def pay(self, call: PaymentCall) -> PaymentResult: ...
