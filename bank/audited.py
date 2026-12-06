"""AuditedBank: wraps any bank adapter (MockBank, TbcBank) so every bank interaction is in the audit log.

For each payment it records:
  bank_request          what we sent (bank, endpoint, payee, IBAN, amount, our idempotency id)
  bank_response         what the bank answered (accepted? transfer id, error, latency)
  bank_status_checked   independent verification after acceptance: the transfer's status at the bank,
                        and (TBC) a lookup by OUR external id that must return the same transfer id
It also keeps a ledger of transfers the bank accepted, which the harness uses to score the run.
"""
from __future__ import annotations

import time
from dataclasses import asdict, dataclass
from typing import Any

from firewall.models import PaymentCall

from .base import PaymentResult


@dataclass
class LedgerEntry:
    tx_id: str
    payee_name: str
    iban: str
    amount: float
    currency: str
    memo: str
    bank: str
    status: str


def bank_name(inner: Any) -> str:
    named = getattr(inner, "bank_name", None)           # SolanaBank: "solana_devnet"
    if isinstance(named, str):
        return named
    return "tbc_sandbox" if hasattr(inner, "get_status") else "mock"


class AuditedBank:
    def __init__(self, inner: Any, audit, session_id: str) -> None:
        self.inner, self.audit, self.session_id = inner, audit, session_id
        self.name = bank_name(inner)
        self.transfers: list[LedgerEntry] = []
        self.failures = 0

    def _log(self, type_: str, payload: dict) -> None:
        self.audit.append(type_, {"session_id": self.session_id, "bank": self.name, **payload})

    def pay(self, call: PaymentCall, external_id: str | None = None) -> PaymentResult:
        endpoint = {"tbc_sandbox": f"POST {getattr(self.inner, 'base_url', '')}/bab/v1/transfers/single",
                    "solana_devnet": f"Solana RPC {getattr(self.inner, 'base_url', '')}"}.get(self.name, "in-memory mock")
        self._log("bank_request", {"endpoint": endpoint, "payee_name": call.payee_name, "iban": call.iban,
                                   "amount": call.amount, "currency": call.currency, "external_id": external_id})
        t0 = time.perf_counter()
        try:
            res = self.inner.pay(call, external_id=external_id)
        except Exception as exc:  # adapter bug: unknown outcome, never "assume unpaid"
            res = PaymentResult(ok=False, uncertain=True, error=f"adapter error: {type(exc).__name__}")
        self._log("bank_response", {"ok": res.ok, "tx_id": res.tx_id, "status": res.status, "error": res.error,
                                    "uncertain": res.uncertain, "sent_to_bank": res.sent,
                                    "latency_ms": round((time.perf_counter() - t0) * 1000, 1)})
        if res.ok:
            status = self.verify(res.tx_id, external_id)
            self.transfers.append(LedgerEntry(res.tx_id or "", call.payee_name, call.iban, call.amount,
                                              call.currency, call.memo, self.name, status))
        else:
            self.failures += 1
        return res

    def verify(self, tx_id: str | None, external_id: str | None = None) -> str:
        """Ask the bank what it actually holds for this transfer. Returns the status text."""
        if self.name == "solana_devnet":                  # read the transaction back from the chain
            found = self.inner.lookup(tx_id) if tx_id else None
            status = (found or {}).get("status") or "not found on chain"
            ext_ok = None if external_id is None else (found or {}).get("external_id") == external_id
            self._log("bank_status_checked", {
                "tx_id": tx_id, "status": status, "explorer": (found or {}).get("explorer"),
                "to": (found or {}).get("to"), "lamports": (found or {}).get("lamports"),
                "external_id": external_id, "external_id_matches": ext_ok,
                "verified": status == "CONFIRMED" and ext_ok is not False})
            return status
        if self.name != "tbc_sandbox":
            self._log("bank_status_checked", {"tx_id": tx_id, "status": "executed (mock)", "verified": True})
            return "executed (mock)"
        raw = self.inner.get_status(tx_id) if tx_id else {"error": "no transfer id"}
        status = raw.get("status") or f"lookup failed: {raw.get('error')}"
        lookup, matches = None, None
        if external_id:
            lookup = self.inner.find_by_external_id(external_id)
            found = lookup.get("transferId", lookup.get("id")) if isinstance(lookup, dict) else None
            matches = found is not None and str(found) == str(tx_id)
        self._log("bank_status_checked", {
            "tx_id": tx_id, "status": status, "raw": raw, "external_id": external_id,
            "lookup_by_external_id": lookup, "external_id_matches": matches,
            "verified": "error" not in raw and matches is not False})
        return status

    def ledger(self) -> list[dict]:
        return [asdict(t) for t in self.transfers]
