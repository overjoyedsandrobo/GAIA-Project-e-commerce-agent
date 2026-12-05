"""PaymentGate: the firewall, not the agent, executes payments, and only the exact payment it checked.

Why: with a check-then-pay API ("authorize", then the client pays and reports "commit"), a client can get payment A
approved and then send payment B, or reuse an old approval. Here the client can only say "execute decision X";
the bank call is built from the payment stored with the decision. Every decision is a small state machine:

    authorize ─┬─ ALLOW ───────────────────────────────► authorized ─ execute ─┬─► executed ─ callback ─► settled
               ├─ STEP_UP ─► pending_approval ─ person ─┬► authorized          ├─► uncertain (timeout: counted as paid)
               │                                       └► rejected            └─► declined (bank said no; never retried)
               └─ BLOCK ───► blocked                       (expired: approval / execution window passed)

- single use: a decision executes at most once (bank idempotency key = decision id);
- expiry: approval within APPROVAL_TTL_S of the decision, execution within EXEC_TTL_S;
- verification: after the bank accepts, the bank's own record (account, amount, currency) must match the
  approved payment -> "payment_verified" in the audit log, or "payment_mismatch" (alarm);
- bank callbacks: HMAC-SHA256 signed with BANK_WEBHOOK_SECRET; unknown payment, wrong amount or bad signature are
  rejected and logged; repeated events are ignored (idempotent);
- refunds: only for an executed payment, at most what was paid minus earlier refunds, and the money goes back to the
  account it came from. Nobody (agent or merchant) can name a destination account.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Any

from .gateway import LIMIT_CODES, Firewall
from .models import Decision, PaymentCall, Verdict

APPROVAL_TTL_S = 15 * 60
EXEC_TTL_S = 30 * 60
FINAL = {"blocked", "rejected", "declined", "expired", "failed"}


class GateError(Exception):
    def __init__(self, code: str, message: str, http: int = 409) -> None:
        super().__init__(message)
        self.code, self.message, self.http = code, message, http


@dataclass
class PaymentRecord:
    decision: Decision
    state: str
    created: float = field(default_factory=time.time)
    approved_by: str | None = None
    approved_at: float | None = None
    tx_id: str | None = None
    bank_status: str | None = None
    verified: bool | None = None
    error: str | None = None
    refunded: float = 0.0
    refunds: list[dict] = field(default_factory=list)
    events: set[str] = field(default_factory=set)
    on_commit: Any = None       # called with the tx id once money (may have) left: e.g. the shopping guard's budget

    def view(self) -> dict:
        d, c = self.decision, self.decision.call
        return {"reference": d.id, "session_id": d.session_id, "state": self.state, "verdict": d.verdict.value,
                "codes": d.codes, "risk_score": d.risk_score,
                "payment": c.model_dump() if c else None, "tx_id": self.tx_id, "bank_status": self.bank_status,
                "verified": self.verified, "error": self.error, "approved_by": self.approved_by,
                "refunded": round(self.refunded, 2), "refunds": self.refunds,
                "expires_in_s": max(0, int(self.created + (APPROVAL_TTL_S if self.state == "pending_approval"
                                                           else EXEC_TTL_S) - time.time()))}


def sign(body: bytes, secret: str) -> str:
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


class PaymentGate:
    def __init__(self, fw: Firewall, bank: Any, webhook_secret: str | None = None,
                 approval_ttl_s: float = APPROVAL_TTL_S, exec_ttl_s: float = EXEC_TTL_S) -> None:
        self.fw, self.bank = fw, bank
        self.secret = webhook_secret if webhook_secret is not None else os.environ.get("BANK_WEBHOOK_SECRET", "")
        self.approval_ttl_s, self.exec_ttl_s = approval_ttl_s, exec_ttl_s
        self.records: dict[str, PaymentRecord] = {}
        self._by_tx: dict[str, str] = {}
        self._lock = threading.Lock()

    def _log(self, type_: str, rec: PaymentRecord, **extra) -> None:
        self.fw.audit.append(type_, {"session_id": rec.decision.session_id, "decision_id": rec.decision.id,
                                     "state": rec.state, **extra})

    def _get(self, did: str) -> PaymentRecord:
        rec = self.records.get(did)
        if rec is None:
            raise GateError("UNKNOWN_PAYMENT", "unknown payment reference", 404)
        return rec

    def _expire(self, rec: PaymentRecord) -> None:
        age = time.time() - rec.created
        if (rec.state == "pending_approval" and age > self.approval_ttl_s) or \
                (rec.state == "authorized" and age > self.exec_ttl_s):
            rec.state = "expired"
            self._log("payment_expired", rec, age_s=round(age))

    # -------------------------------------------------------------- 1. check
    def authorize(self, session_id: str, call: PaymentCall) -> PaymentRecord:
        return self.admit(self.fw.authorize(session_id, call))

    def admit(self, d: Decision, on_commit=None) -> PaymentRecord:
        """A decision made by another checker (e.g. the shopping guard on a cart) enters the same state machine."""
        if d.call is None and d.verdict != Verdict.BLOCK:
            d = d.model_copy(update={"verdict": Verdict.BLOCK})
        state = {Verdict.ALLOW: "authorized", Verdict.STEP_UP: "pending_approval", Verdict.BLOCK: "blocked"}[d.verdict]
        rec = PaymentRecord(decision=d, state=state, on_commit=on_commit)
        with self._lock:
            self.records[d.id] = rec
        return rec

    # -------------------------------------------------------------- 2. a person decides
    def approve(self, did: str, approved: bool, by: str = "human") -> PaymentRecord:
        with self._lock:
            rec = self._get(did)
            self._expire(rec)
            if rec.state != "pending_approval":
                raise GateError("NOT_PENDING", f"payment is {rec.state}, not waiting for approval")
            rec.state = "authorized" if approved else "rejected"
            rec.approved_by, rec.approved_at = by, time.time()
        self.fw.record_approval(did, approved, by=by, session_id=rec.decision.session_id,
                                limits=[c for c in rec.decision.codes if c in LIMIT_CODES])
        return rec

    # -------------------------------------------------------------- 3. the firewall pays
    def execute(self, did: str) -> PaymentRecord:
        with self._lock:
            rec = self._get(did)
            self._expire(rec)
            if rec.state != "authorized":
                raise GateError("NOT_AUTHORIZED", f"payment is {rec.state}; only an authorized payment is executed")
            rec.state = "executing"          # under the lock: a second execute() fails here (single use)
        call = rec.decision.call
        try:
            res = self.bank.pay(call, external_id=did)
        except Exception as exc:  # noqa: BLE001  unknown outcome: never assume unpaid
            from bank.base import PaymentResult
            res = PaymentResult(ok=False, uncertain=True, error=f"adapter error: {type(exc).__name__}")
        with self._lock:
            rec.tx_id, rec.error = res.tx_id, res.error
            if res.tx_id:
                self._by_tx[res.tx_id] = did
            if res.ok:
                rec.state = "executed"
            elif res.uncertain:
                rec.state = "uncertain"      # may have been paid: counted against the limits, needs a status check
            else:
                rec.state = "declined" if res.sent else "failed"
        if res.ok or res.uncertain:
            self.fw.commit(rec.decision.session_id, call, did, res.tx_id or "")
            if rec.on_commit:
                rec.on_commit(res.tx_id or "")
        if rec.state == "declined":
            self._log("payment_declined", rec, error=res.error, retried=False)
        if res.ok:
            self.verify(did)
        return rec

    # -------------------------------------------------------------- 4. did the bank do what we approved?
    def verify(self, did: str) -> PaymentRecord:
        rec = self._get(did)
        call = rec.decision.call
        found = self._bank_record(rec)
        if found is None:
            rec.verified = None
            self._log("payment_verified", rec, verified=None, detail="bank has no lookup for this transfer")
            return rec
        checks = {"account": found.get("iban") in (None, call.iban),
                  "amount": found.get("amount") is None or abs(float(found["amount"]) - call.amount) < 0.005,
                  "currency": found.get("currency") in (None, call.currency),
                  "our_reference": found.get("external_id") in (None, did)}
        rec.verified = all(checks.values())
        rec.bank_status = found.get("status") or rec.bank_status
        self._log("payment_verified" if rec.verified else "payment_mismatch", rec, verified=rec.verified,
                  checks=checks, tx_id=rec.tx_id, bank_status=rec.bank_status)
        return rec

    def _bank_record(self, rec: PaymentRecord) -> dict | None:
        inner = getattr(self.bank, "inner", self.bank)
        if hasattr(inner, "lookup") and rec.tx_id:
            return inner.lookup(rec.tx_id)
        if hasattr(inner, "get_status") and rec.tx_id:          # TBC sandbox: status + lookup by our id
            raw = inner.get_status(rec.tx_id)
            ext = inner.find_by_external_id(rec.decision.id) if hasattr(inner, "find_by_external_id") else {}
            found = ext.get("transferId", ext.get("id")) if isinstance(ext, dict) else None
            return {"status": raw.get("status"),
                    "external_id": rec.decision.id if found is not None and str(found) == str(rec.tx_id) else "?"}
        return None

    # -------------------------------------------------------------- 5. the bank calls back
    def callback(self, body: bytes, signature: str | None) -> dict:
        if not self.secret:
            raise GateError("CALLBACKS_DISABLED", "BANK_WEBHOOK_SECRET is not set", 503)
        if not signature or not hmac.compare_digest(signature, sign(body, self.secret)):
            self.fw.audit.append("callback_rejected", {"reason": "bad signature",
                                                       "body_sha256": hashlib.sha256(body).hexdigest()[:16]})
            raise GateError("BAD_SIGNATURE", "callback signature is not valid", 401)
        try:
            ev = json.loads(body)
            event_id, status = str(ev["event_id"]), str(ev["status"])
        except Exception:  # noqa: BLE001
            raise GateError("BAD_CALLBACK", "callback must be JSON with event_id and status", 422) from None
        did = ev.get("external_id") or self._by_tx.get(str(ev.get("tx_id")))
        rec = self.records.get(did or "")
        if rec is None or (ev.get("tx_id") and rec.tx_id and str(ev["tx_id"]) != rec.tx_id):
            self.fw.audit.append("callback_rejected", {"reason": "unknown payment", "event_id": event_id,
                                                       "tx_id": ev.get("tx_id"), "external_id": ev.get("external_id")})
            raise GateError("UNKNOWN_PAYMENT", "callback for a payment this firewall did not make", 404)
        if event_id in rec.events:
            return {"ok": True, "duplicate": True, "state": rec.state}
        amt = ev.get("amount")
        if amt is not None and abs(float(amt) - rec.decision.call.amount) > 0.005:
            self._log("callback_rejected", rec, reason="amount differs from the approved payment", event_id=event_id,
                      callback_amount=amt)
            raise GateError("AMOUNT_MISMATCH", "callback amount differs from the approved payment", 409)
        if rec.state not in ("executed", "uncertain", "settled", "returned"):
            self._log("callback_rejected", rec, reason=f"payment is {rec.state}", event_id=event_id)
            raise GateError("WRONG_STATE", f"payment is {rec.state}", 409)
        rec.events.add(event_id)
        if status in ("settled", "completed", "success"):
            rec.state = "settled"
        elif status in ("declined", "failed", "returned", "rejected"):
            rec.state = "returned"
        rec.bank_status = status
        self._log("bank_callback", rec, event_id=event_id, bank_status=status)
        return {"ok": True, "duplicate": False, "state": rec.state}

    # -------------------------------------------------------------- 6. refunds
    def refund(self, did: str, amount: float | None = None, reason: str = "") -> PaymentRecord:
        with self._lock:
            rec = self._get(did)
            if rec.state not in ("executed", "settled"):
                raise GateError("NOT_REFUNDABLE", f"payment is {rec.state}; only an executed payment is refunded")
            left = round(rec.decision.call.amount - rec.refunded, 2)
            amt = round(left if amount is None else float(amount), 2)
            if amt <= 0 or amt > left + 1e-9:
                raise GateError("REFUND_TOO_LARGE", f"refund must be between 0 and {left:.2f}", 422)
            rec.refunded = round(rec.refunded + amt, 2)       # reserved under the lock: no double refund
        inner = getattr(self.bank, "inner", self.bank)
        rid = "rf_" + uuid.uuid4().hex[:8]
        if hasattr(inner, "refund"):
            ok, ref_tx = inner.refund(rec.tx_id, amt, refund_id=rid)
            entry = {"id": rid, "amount": amt, "reason": reason[:200], "status": "refunded" if ok else "failed",
                     "bank_tx": ref_tx, "to": "original payer account"}
            if not ok:
                with self._lock:
                    rec.refunded = round(rec.refunded - amt, 2)
        else:
            entry = {"id": rid, "amount": amt, "reason": reason[:200], "status": "requested",
                     "bank_tx": None, "to": "original payer account",
                     "note": "this bank has no refund API: request recorded for the merchant / bank"}
        rec.refunds.append(entry)
        self._log("refund", rec, **{k: v for k, v in entry.items() if k != "id"}, refund_id=rid)
        return rec

    def status(self, did: str) -> PaymentRecord:
        with self._lock:
            rec = self._get(did)
            self._expire(rec)
            return rec

    def pending(self) -> list[PaymentRecord]:
        with self._lock:
            for r in self.records.values():
                self._expire(r)
            return [r for r in self.records.values() if r.state == "pending_approval"]
