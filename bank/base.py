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
    status: str | None = None
    # True when the request may have reached the bank but the outcome is unknown
    # (timeout, 5xx, duplicate-id reply). The guard then counts it as paid, conservatively.
    uncertain: bool = False
    # False when the adapter refused locally and NOTHING was sent to the bank (config/validation/auth).
    sent: bool = True


class BankAdapter(Protocol):
    def pay(self, call: PaymentCall, external_id: str | None = None) -> PaymentResult: ...
