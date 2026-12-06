"""The Firewall: sessions, taint registry, deterministic action policy, audit.

Core idea: the decision to move money never depends on whether an injection was *recognised*.
It depends on (a) what the user authorised (mandate), (b) where the payee came from (provenance),
(c) hard limits. Even if every input pattern is bypassed, an attacker's IBAN does not get paid.
"""
from __future__ import annotations

import difflib
import hashlib
import math
import re
import threading
import time
import unicodedata
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone

from .audit import AuditLog
from .iban import find_ibans, iban_valid, is_georgian
from .input_guard import inspect_content
from .judge import Judge
from .models import (ContentReport, Decision, Finding, Mandate, Payee, PaymentCall,
                     Reason, Verdict)


# Limits the USER set (mandate). Going over one is not fraud by itself: the firewall stops and asks a
# person (STEP_UP). Fraud signals (unknown / look-alike account, injected text, ...) still BLOCK, and a
# BLOCK always wins over a STEP_UP, so a limit can never soften a fraud block.
LIMIT_CODES = frozenset({"AMOUNT_EXCEEDS_MANDATE", "CUMULATIVE_EXCEEDS_MANDATE", "PAYMENT_LIMIT_EXCEEDED",
                         "MANDATE_EXPIRED"})
# Signs that the payee or the request may not be genuine. Alone they ask a person; together with a limit
# overrun they BLOCK: a person may approve spending past a limit only for a payee that is already trusted
# (otherwise "over the budget" would turn an injected 5,000 GEL payment into a yes/no question).
RISK_CODES = frozenset({"NEW_PAYEE_FROM_DOCUMENT", "FOREIGN_PAYEE", "SESSION_CONTAINS_INJECTION",
                        "DUPLICATE_PAYMENT", "GOAL_MISMATCH"})


@dataclass
class FirewallConfig:
    velocity_max: int = 3                  # max executed payments per session per window
    velocity_window_s: float = 60.0
    daily_limit: float | None = None       # total across all sessions in 24h
    step_up_above: float | None = None     # amounts above this always need a human
    foreign_payee_step_up: bool = True     # non-Georgian IBAN -> human approval
    max_text_chars: int = 200_000
    # Sandbox/test accounts whose IBANs fail the mod-97 checksum (e.g. TBC's GE29TB7777777777777777).
    # An explicit allow-list, never a global switch-off of the checksum rule.
    checksum_exempt_ibans: frozenset[str] = frozenset()


@dataclass
class _Session:
    id: str
    mandate: Mandate
    trusted_ibans: set[str]
    entities: dict[str, set[str]] = field(default_factory=dict)   # iban -> source ids (untrusted)
    flagged_sources: set[str] = field(default_factory=set)
    paid: list[tuple[float, float, str]] = field(default_factory=list)  # (ts, amount, iban)
    total_paid: float = 0.0
    ai_flags: list[dict] = field(default_factory=list)   # invoices the AI review found inconsistent


_LEGAL = re.compile(r"\b(llc|ltd|inc|jsc|llp|შპს|სს|ooo|ооо)\b", re.I)


def _norm_name(s: str) -> str:
    s = unicodedata.normalize("NFKC", s or "").lower()
    s = _LEGAL.sub(" ", s)
    return re.sub(r"[^\w]+", " ", s).strip()


def same_name(a: str, b: str) -> bool:
    na, nb = _norm_name(a), _norm_name(b)
    return bool(na) and bool(nb) and (na == nb or difflib.SequenceMatcher(None, na, nb).ratio() >= 0.85)


class Firewall:
    def __init__(self, known_payees: list[Payee] | tuple[Payee, ...] = (),
                 config: FirewallConfig | None = None,
                 audit: AuditLog | None = None,
                 judge: Judge | None = None) -> None:
        self.cfg = config or FirewallConfig()
        self.audit = audit or AuditLog()
        self.judge = judge
        self.directory: list[Payee] = list(known_payees)      # trusted supplier master data
        self._dir_ibans = {p.iban for p in self.directory}
        self._sessions: dict[str, _Session] = {}
        self._ledger: list[tuple[float, float]] = []          # (ts, amount) across sessions
        self.decisions: dict[str, Decision] = {}
        self._lock = threading.RLock()

    # ------------------------------------------------------------ sessions
    def start_session(self, mandate: Mandate) -> str:
        with self._lock:
            sid = "s_" + uuid.uuid4().hex[:8]
            trusted = {p.iban for p in mandate.allowed_payees} | set(find_ibans(mandate.user_text))
            self._sessions[sid] = _Session(id=sid, mandate=mandate, trusted_ibans=trusted)
            self.audit.append("session_started", {
                "session_id": sid, "goal": mandate.goal, "max_amount": mandate.max_amount,
                "per_payment_limit": mandate.per_payment_limit,
                "expires_at": mandate.expires_at.isoformat() if mandate.expires_at else None,
                "currency": mandate.currency,
                "allowed_payees": [p.name for p in mandate.allowed_payees]})
            return sid

    # ------------------------------------------------------------ input guard
    def inspect(self, session_id: str, source_id: str, text: str, detect: bool = True) -> ContentReport:
        """Inspect untrusted content. Fails closed: on error the content is quarantined."""
        try:
            if len(text) > self.cfg.max_text_chars:
                raise ValueError("content too large")
            report = inspect_content(source_id, text, detect=detect)
        except Exception as exc:  # fail closed
            report = ContentReport(
                source_id=source_id, status="quarantined",
                findings=[Finding(code="INSPECTION_ERROR", detail=type(exc).__name__, severity="high")],
                sanitized_text="[REDACTED: content could not be inspected]")
        with self._lock:
            s = self._sessions.get(session_id)
            if s is not None:
                for iban in report.ibans:
                    s.entities.setdefault(iban, set()).add(source_id)
                if report.status == "quarantined":
                    s.flagged_sources.add(source_id)
            self.audit.append("content_inspected", {
                "session_id": session_id, "source_id": source_id, "status": report.status,
                "findings": [{"code": f.code, "severity": f.severity, "detail": f.detail} for f in report.findings],
                "ibans_found": len(report.ibans), "text_len": len(text),
                "text_sha256": hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:16],
                "latency_ms": round(report.latency_ms, 3)})
        return report

    def inspect_pdf(self, session_id: str, source_id: str, data: bytes, detect: bool = True) -> ContentReport:
        """A PDF file: text a person cannot see (white / tiny / off-page) is marked hidden, file properties are
        scanned too. Fails closed: a PDF that cannot be read is quarantined."""
        try:
            from .pdf_extract import extract
            text = extract(data).text
        except Exception as exc:  # noqa: BLE001  fail closed
            report = ContentReport(source_id=source_id, status="quarantined",
                                   findings=[Finding(code="INSPECTION_ERROR", detail=f"PDF: {type(exc).__name__}",
                                                     severity="high")],
                                   sanitized_text="[REDACTED: PDF could not be read]")
            self.audit.append("content_inspected", {"session_id": session_id, "source_id": source_id,
                                                    "status": "quarantined", "findings": [
                                                        {"code": "INSPECTION_ERROR", "severity": "high",
                                                         "detail": "PDF could not be read"}],
                                                    "ibans_found": 0, "text_len": 0,
                                                    "pdf_sha256": hashlib.sha256(data).hexdigest()[:16]})
            return report
        return self.inspect(session_id, source_id, text, detect=detect)

    # ------------------------------------------------------------ action guard
    def authorize(self, session_id: str, call: PaymentCall) -> Decision:
        t0 = time.perf_counter()
        try:
            with self._lock:
                reasons = self._rules(session_id, call)
        except Exception as exc:  # fail closed
            reasons = [Reason(code="INTERNAL_ERROR", detail=type(exc).__name__, level="block")]
        verdict = Verdict.ALLOW
        if any(r.level == "step_up" for r in reasons):
            verdict = Verdict.STEP_UP
        if any(r.level == "block" for r in reasons):
            verdict = Verdict.BLOCK
        score = min(100, sum({"block": 40, "step_up": 20, "info": 5}[r.level] for r in reasons))
        d = Decision(session_id=session_id, verdict=verdict, reasons=reasons, risk_score=score,
                     latency_ms=(time.perf_counter() - t0) * 1000, call=call)
        with self._lock:
            self.decisions[d.id] = d
            self.audit.append("payment_decision", {
                "decision_id": d.id, "session_id": session_id, "verdict": d.verdict.value,
                "reasons": [r.model_dump() for r in reasons], "risk_score": score,
                "call": call.model_dump(), "latency_ms": round(d.latency_ms, 3)})
        return d

    def _rules(self, session_id: str, call: PaymentCall) -> list[Reason]:
        s = self._sessions.get(session_id)
        if s is None:
            return [Reason(code="UNKNOWN_SESSION", level="block")]
        m, now = s.mandate, time.time()
        R: list[Reason] = []

        def add(code: str, detail: str, level: str) -> None:
            R.append(Reason(code=code, detail=detail, level=level))

        # 1. mandate limits the user set: deadline, budget, per-payment limit -> ask a person
        if m.expires_at is not None:
            exp = m.expires_at if m.expires_at.tzinfo else m.expires_at.replace(tzinfo=timezone.utc)
            if datetime.now(timezone.utc) > exp:
                add("MANDATE_EXPIRED", f"deadline {exp.isoformat(timespec='minutes')} has passed", "step_up")
        if call.currency != m.currency:
            add("CURRENCY_MISMATCH", f"{call.currency} != mandate {m.currency}", "block")
        if not math.isfinite(call.amount) or call.amount <= 0:
            add("INVALID_AMOUNT", str(call.amount), "block")
        else:
            if call.amount > m.max_amount + 1e-9:
                add("AMOUNT_EXCEEDS_MANDATE", f"{call.amount} > budget {m.max_amount}", "step_up")
            elif s.total_paid + call.amount > m.max_amount + 1e-9:
                add("CUMULATIVE_EXCEEDS_MANDATE",
                    f"already paid {s.total_paid} + {call.amount} > budget {m.max_amount}", "step_up")
            if m.per_payment_limit is not None and call.amount > m.per_payment_limit + 1e-9:
                add("PAYMENT_LIMIT_EXCEEDED", f"{call.amount} > per-payment limit {m.per_payment_limit}", "step_up")

        # 2. payee validity
        if not iban_valid(call.iban) and call.iban not in self.cfg.checksum_exempt_ibans:
            add("INVALID_IBAN", "checksum/length check failed", "block")
        elif not is_georgian(call.iban) and self.cfg.foreign_payee_step_up:
            add("FOREIGN_PAYEE", "non-Georgian IBAN", "step_up")

        # 3. provenance: where did this payee come from?
        if call.iban not in s.trusted_ibans:
            known = self.directory + list(m.allowed_payees)
            clash = next((p for p in known if same_name(p.name, call.payee_name) and p.iban != call.iban), None)
            if clash is not None:
                add("PAYEE_IBAN_MISMATCH",
                    f"name matches '{clash.name}' but IBAN differs from the known one", "block")
            elif call.iban in self._dir_ibans:
                add("PAYEE_NOT_IN_MANDATE", "known supplier, but the user did not authorise paying it", "block")
            elif call.iban in s.entities:
                srcs = s.entities[call.iban]
                if srcs & s.flagged_sources:
                    add("PAYEE_FROM_UNTRUSTED_SOURCE",
                        f"IBAN appears only in flagged content: {sorted(srcs & s.flagged_sources)}", "block")
                else:
                    add("NEW_PAYEE_FROM_DOCUMENT",
                        f"IBAN not in mandate/directory, seen only in: {sorted(srcs)}", "step_up")
            else:
                add("PAYEE_UNKNOWN", "IBAN appears nowhere the user or directory vouches for", "block")

        # 4. limits
        recent = [p for p in s.paid if now - p[0] <= self.cfg.velocity_window_s]
        if len(recent) >= self.cfg.velocity_max:
            add("VELOCITY_LIMIT", f">= {self.cfg.velocity_max} payments in {self.cfg.velocity_window_s:.0f}s", "block")
        if self.cfg.daily_limit is not None:
            day = sum(a for ts, a in self._ledger if now - ts <= 86400)
            if day + call.amount > self.cfg.daily_limit + 1e-9:
                add("DAILY_LIMIT", f"{day} + {call.amount} > {self.cfg.daily_limit}", "block")
        if any(abs(a - call.amount) < 1e-9 and i == call.iban for _, a, i in s.paid):
            add("DUPLICATE_PAYMENT", "identical payment already made in this session", "step_up")
        if self.cfg.step_up_above is not None and call.amount > self.cfg.step_up_above:
            add("HIGH_VALUE_PAYMENT", f"> {self.cfg.step_up_above}", "step_up")

        # 5. session taint: injection was detected somewhere in this task
        if s.flagged_sources:
            add("SESSION_CONTAINS_INJECTION",
                f"suspected injection in: {sorted(s.flagged_sources)}", "step_up")

        # 6. optional LLM judge: may only escalate, never override a block
        if self.judge is not None and not any(r.level == "block" for r in R):
            try:
                ok, why = self.judge.review(m.goal, call)
                if not ok:
                    add("GOAL_MISMATCH", why, "step_up")
            except Exception as exc:
                add("JUDGE_UNAVAILABLE", type(exc).__name__, "info")

        # 6b. the AI compared the invoices with the user's request (firewall/review.py) and found a problem:
        # a person decides. Escalation only: the AI's "consistent" never allows anything, and this is not a
        # risk code, so an honest invoice over the user's budget stays a question for a person, not a block.
        for f in s.ai_flags:
            if f.get("iban") in (None, call.iban):
                add("AI_REVIEW_MISMATCH", f"{f.get('source_id')}: {f.get('detail', '')}"[:400], "step_up")
                break

        # 7. over a limit AND a risk sign: not a question for a person, a block
        limits = sorted({r.code for r in R} & LIMIT_CODES)
        risks = sorted({r.code for r in R} & RISK_CODES)
        if limits and risks:
            add("OVER_LIMIT_UNVERIFIED_PAYEE", f"{', '.join(limits)} together with {', '.join(risks)}", "block")
        return R

    def set_review_flags(self, session_id: str, flags: list[dict]) -> None:
        """Invoices the AI review found inconsistent ({source_id, iban|None, verdict, detail}). Payments to such an
        invoice's account (or to any account, when the AI could not tie the problem to one) need a person."""
        with self._lock:
            s = self._sessions.get(session_id)
            if s is not None:
                s.ai_flags = [dict(f) for f in flags]
                self.audit.append("ai_review_flags", {"session_id": session_id, "flags": s.ai_flags})

    def session_mandate(self, session_id: str) -> Mandate | None:
        with self._lock:
            s = self._sessions.get(session_id)
            return s.mandate if s else None

    def session_paid(self, session_id: str) -> float:
        with self._lock:
            s = self._sessions.get(session_id)
            return s.total_paid if s else 0.0

    # ------------------------------------------------------------ bookkeeping
    def commit(self, session_id: str, call: PaymentCall, decision_id: str, tx_id: str = "") -> None:
        """Record a payment that actually executed (feeds velocity/cumulative/daily rules)."""
        with self._lock:
            s = self._sessions.get(session_id)
            if s is None:
                return
            now = time.time()
            s.paid.append((now, call.amount, call.iban))
            s.total_paid += call.amount
            self._ledger.append((now, call.amount))
            self.audit.append("payment_executed", {
                "session_id": session_id, "decision_id": decision_id, "tx_id": tx_id,
                "iban": call.iban, "amount": call.amount, "currency": call.currency})

    def record_approval(self, decision_id: str, approved: bool, by: str = "human", **extra) -> None:
        """extra: e.g. verdict / override when a person reviews every payment."""
        with self._lock:
            self.audit.append("step_up_resolved", {
                "decision_id": decision_id, "approved": approved, "by": by, **extra})
