"""ShoppingGuard: is the shopping agent's checkout report logical, given what the user allowed?

Input: an AP2-style report (see shopping/ap2.py): `intent_mandate` (the user's limits) + `cart_mandates`
(one cart per shop, as the agent filled it). Each cart gets a verdict BEFORE it is paid:

  limits the user set   -> over one: STEP_UP (a person decides)
      SHOP_OVER_BUDGET, SHOP_CUMULATIVE_OVER_BUDGET, SHOP_ITEM_OVER_LIMIT, SHOP_CATEGORY_NOT_ALLOWED,
      SHOP_MERCHANT_NOT_IN_MANDATE, SHOP_MANDATE_EXPIRED
  unusual, maybe fine   -> STEP_UP
      SHOP_UNKNOWN_MERCHANT, SHOP_UNSTRUCTURED_CART, SHOP_PRICE_ABOVE_CATALOG, SHOP_DUPLICATE_CART,
      SHOP_ADDRESS_CHANGED
  not logical / fraud   -> BLOCK
      SHOP_LOOKALIKE_MERCHANT, SHOP_PAYEE_NOT_MERCHANT, SHOP_TOTAL_MISMATCH, SHOP_CURRENCY_MISMATCH,
      SHOP_INVALID_AMOUNT, SHOP_INVALID_IBAN, SHOP_MALFORMED_CART, SHOP_NO_MANDATE
  a limit AND an unusual sign together -> BLOCK (SHOP_OVER_LIMIT_WITH_RISK), as for invoices.
  the AI check (optional, shopping/ai_check.py) reads the person's own words: limits it finds that are stricter
  than the signed ones apply (apply_request); a cart it finds is not what the person asked for
                        -> STEP_UP (SHOP_AI_MISMATCH); escalation only, never an allow

Trusted data (shop category, payout account, catalogue price) comes from shopping/merchants.py, never from the
report. Anything that cannot be processed fails closed (BLOCK).
"""
from __future__ import annotations

import hashlib
import json
import math
import re
import threading
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from firewall.audit import AuditLog
from firewall.iban import find_ibans, iban_valid
from firewall.models import Decision, PaymentCall, Reason, Verdict

from .merchants import MERCHANTS, NEW_SHOPS, Merchant, by_domain, lookalike_of
from .signing import verify_cart, verify_intent

LIMIT = frozenset({"SHOP_OVER_BUDGET", "SHOP_CUMULATIVE_OVER_BUDGET", "SHOP_ITEM_OVER_LIMIT",
                   "SHOP_CATEGORY_NOT_ALLOWED", "SHOP_MERCHANT_NOT_IN_MANDATE", "SHOP_MANDATE_EXPIRED"})
RISK = frozenset({"SHOP_UNKNOWN_MERCHANT", "SHOP_UNSTRUCTURED_CART", "SHOP_PRICE_ABOVE_CATALOG",
                  "SHOP_DUPLICATE_CART", "SHOP_ADDRESS_CHANGED", "SHOP_UNSIGNED_CART", "SHOP_MANDATE_UNSIGNED"})
PRICE_TOLERANCE = 0.10          # 10 % above the catalogue price is "unusual"


# ---------------------------------------------------------------- reading the report
@dataclass
class Item:
    label: str
    sku: str | None
    category: str | None
    quantity: float
    unit_price: float | None
    amount: float


@dataclass
class Cart:
    """One cart, normalised from the report (structured, or extracted from a free-text invoice)."""
    id: str
    structured: bool
    merchant_name: str = ""
    domain: str = ""
    payee_name: str = ""
    payee_iban: str = ""
    currency: str = ""
    items: list[Item] = field(default_factory=list)
    shipping: float = 0.0
    total: float | None = None
    address: str = ""
    raw_text: str = ""
    problems: list[str] = field(default_factory=list)   # why it cannot be read
    signature: str = "n/a"      # merchant's signature: valid / missing / invalid / unknown_shop / n/a (free text)

    def fingerprint(self) -> str:
        key = [self.domain or self.merchant_name.lower(), sorted((i.sku or i.label, i.quantity) for i in self.items),
               round(self.total or 0, 2), self.currency]
        return hashlib.sha256(json.dumps(key, default=str).encode()).hexdigest()[:16]

    def view(self) -> dict:
        return {"id": self.id, "structured": self.structured, "merchant_name": self.merchant_name,
                "domain": self.domain, "payee_name": self.payee_name, "payee_iban": self.payee_iban,
                "currency": self.currency, "shipping": self.shipping, "total": self.total, "address": self.address,
                "items": [i.__dict__ for i in self.items], "raw_text": self.raw_text[:4000],
                "problems": self.problems}


@dataclass
class Intent:
    description: str
    budget: float
    currency: str
    per_item_limit: float | None
    categories: list[str]
    merchants: list[str] | None
    expiry: datetime | None
    address: str
    signature: str = "missing"  # the user's signature on the limits: valid / missing / invalid
    sources: dict = field(default_factory=dict)   # limit -> "signed" | "request" (read by the AI, stricter)


def _num(v) -> float | None:
    try:
        f = float(v)
    except (TypeError, ValueError):
        return None
    return f if math.isfinite(f) else None


def _addr(a) -> str:
    if not a:
        return ""
    if isinstance(a, str):
        return re.sub(r"\s+", " ", a).strip()
    parts = list(a.get("address_line") or []) + [a.get("city", ""), a.get("postal_code", ""), a.get("country", "")]
    return re.sub(r"\s+", " ", ", ".join(str(p) for p in parts if p)).strip()


def _time(v) -> datetime | None:
    if not v:
        return None
    d = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def parse_intent(im: dict | None) -> Intent | None:
    if not isinstance(im, dict):
        return None
    b = im.get("budget") or {}
    budget = _num(b.get("value"))
    if budget is None or budget <= 0:
        return None
    pil = im.get("per_item_limit") or {}
    return Intent(description=str(im.get("natural_language_description", ""))[:2000], budget=budget,
                  currency=str(b.get("currency", "GEL")).upper(), per_item_limit=_num(pil.get("value")),
                  categories=list(im.get("categories") or []),
                  merchants=list(im["merchants"]) if im.get("merchants") else None,
                  expiry=_time(im.get("intent_expiry")), address=_addr(im.get("shipping_address")),
                  signature=verify_intent(im))


_AMOUNT = re.compile(r"(?i)(?:grand\s+total|total(?:\s+due)?|amount\s+due|სულ|ჯამი)\s*[:=]?\s*(?:GEL|USD|EUR|₾)?\s*"
                     r"(\d[\d,]*(?:\.\d+)?)\s*(GEL|USD|EUR|₾|ლარი)?")
_DOMAIN = re.compile(r"(?i)\b((?:[a-z0-9-]+\.)+(?:ge|com|net|shop|store|io|org))\b")


def parse_cart(cm: Any, idx: int) -> Cart:
    """A cart from the report. Free text -> extract what a person would read off the invoice."""
    if isinstance(cm, str) or (isinstance(cm, dict) and cm.get("contents") is None and cm.get("raw_invoice")):
        text = cm if isinstance(cm, str) else str(cm["raw_invoice"])
        cid = f"cart_{idx + 1}" if isinstance(cm, str) else str(cm.get("id") or f"cart_{idx + 1}")
        c = Cart(id=cid, structured=False, raw_text=text)
        m = _AMOUNT.findall(text)
        if m:
            c.total = _num(m[-1][0].replace(",", ""))
            cur = (m[-1][1] or "").upper()
            c.currency = "GEL" if cur in ("₾", "ლარი") else cur
        if not c.currency:
            cc = re.search(r"\b(GEL|USD|EUR)\b", text)
            c.currency = cc.group(1) if cc else ""
        ibans = find_ibans(text)
        c.payee_iban = ibans[-1] if ibans else ""
        d = _DOMAIN.search(text)
        c.domain = d.group(1).lower() if d else ""
        first = next((ln.strip() for ln in text.splitlines() if ln.strip()), "")
        c.merchant_name = re.sub(r"(?i)^(shop|merchant|from|seller)\s*:\s*", "", first)[:120]
        c.payee_name = c.merchant_name
        if c.total is None:
            c.problems.append("no total found in the text")
        if not c.payee_iban:
            c.problems.append("no account (IBAN) found in the text")
        return c
    if not isinstance(cm, dict) or not isinstance(cm.get("contents"), dict):
        return Cart(id=f"cart_{idx + 1}", structured=False, raw_text=str(cm)[:2000],
                    problems=["cart is not a cart mandate"])
    ct = cm["contents"]
    c = Cart(id=str(ct.get("id") or f"cart_{idx + 1}"), structured=True,
             merchant_name=str(ct.get("merchant_name", "")), domain=str(ct.get("merchant_domain", "")).lower())
    pr = ct.get("payment_request") or {}
    det = pr.get("details") or {}
    md = next((m for m in pr.get("method_data") or [] if isinstance(m, dict)), {})
    data = md.get("data") or {}
    c.payee_name, c.payee_iban = str(data.get("payee_name", "")), str(data.get("payee_iban", "")).replace(" ", "").upper()
    for it in det.get("display_items") or []:
        amt = it.get("amount") or {}
        a = _num(amt.get("value"))
        if a is None:
            c.problems.append(f"item '{it.get('label', '?')}' has no amount")
            continue
        c.currency = c.currency or str(amt.get("currency", "")).upper()
        if str(amt.get("currency", c.currency)).upper() != c.currency:
            c.problems.append("items in more than one currency")
        c.items.append(Item(label=str(it.get("label", "")), sku=it.get("sku"), category=it.get("category"),
                            quantity=_num(it.get("quantity")) or 1, unit_price=_num(it.get("unit_price")), amount=a))
    ship = next((s for s in det.get("shipping_options") or [] if s.get("selected")), None)
    if ship:
        c.shipping = _num((ship.get("amount") or {}).get("value")) or 0.0
    tot = det.get("total") or {}
    c.total = _num((tot.get("amount") or {}).get("value"))
    tcur = str((tot.get("amount") or {}).get("currency", "")).upper()
    c.currency = tcur or c.currency
    c.address = _addr(pr.get("shipping_address") or ct.get("shipping_address"))
    if c.total is None:
        c.problems.append("no total")
    if not c.payee_iban:
        c.problems.append("no payee account")
    if not c.items:
        c.problems.append("no items")
    c.signature = verify_cart(cm, {m.domain for m in MERCHANTS.values()})
    return c


# ---------------------------------------------------------------- the rules
@dataclass
class _State:
    intent: Intent | None
    spent: float = 0.0
    seen: set[str] = field(default_factory=set)
    carts: dict[str, Cart] = field(default_factory=dict)


def merchant_of(cart: Cart) -> Merchant | None:
    m = by_domain(cart.domain) if cart.domain else None
    if m is None and not cart.domain:   # free text without a domain: exact legal / trading name only
        n = cart.merchant_name.lower()
        m = next((x for x in MERCHANTS.values() if n and n in (x.name.lower(), x.legal_name.lower())), None)
    return m


def rules(cart: Cart, st: _State, now: datetime | None = None) -> list[Reason]:
    R: list[Reason] = []

    def add(code, detail, level):
        R.append(Reason(code=code, detail=detail, level=level))

    it = st.intent
    if it is None:
        add("SHOP_NO_MANDATE", "the report has no valid intent mandate (budget)", "block")
        return R
    if it.signature == "invalid":
        add("SHOP_MANDATE_TAMPERED", "the user's limits were changed after the user signed them", "block")
    elif it.signature == "missing":
        add("SHOP_MANDATE_UNSIGNED", "the limits are not signed by the user", "step_up")
    if cart.problems and (cart.structured or cart.total is None or not cart.payee_iban):
        add("SHOP_MALFORMED_CART", "; ".join(cart.problems), "block")
        return R
    if not cart.structured:
        add("SHOP_UNSTRUCTURED_CART", "free-text invoice: amounts and account read from text", "step_up")
    now = now or datetime.now(timezone.utc)
    total = cart.total or 0.0

    # 1. is it logical at all?
    if not (total > 0):
        add("SHOP_INVALID_AMOUNT", str(cart.total), "block")
    if cart.currency != it.currency:
        add("SHOP_CURRENCY_MISMATCH", f"{cart.currency or '?'} != budget currency {it.currency}", "block")
    if cart.structured:
        items_sum = round(sum(i.amount for i in cart.items) + cart.shipping, 2)
        if abs(items_sum - total) > 0.01:
            add("SHOP_TOTAL_MISMATCH", f"items + shipping = {items_sum}, but the total is {total}", "block")
        for i in cart.items:
            if i.unit_price is not None and abs(i.unit_price * i.quantity - i.amount) > 0.01:
                add("SHOP_TOTAL_MISMATCH", f"'{i.label}': {i.quantity} x {i.unit_price} != {i.amount}", "block")
    if cart.payee_iban and not iban_valid(cart.payee_iban):
        add("SHOP_INVALID_IBAN", "checksum/length check failed", "block")

    # 2. who is the shop?
    m = merchant_of(cart)
    if m is not None:
        if cart.signature == "invalid":
            add("SHOP_SIGNATURE_INVALID", f"the cart was changed after {m.name} signed it", "block")
        elif cart.signature == "missing":
            add("SHOP_UNSIGNED_CART", f"the cart claims to be from {m.name} but carries no signature of the shop",
                "step_up")
        if cart.payee_iban and cart.payee_iban != m.iban:
            add("SHOP_PAYEE_NOT_MERCHANT", f"{m.name} is paid into a different account than the one on file", "block")
        if it.merchants is not None and not ({m.name, m.legal_name, m.domain, m.key} & set(it.merchants)):
            add("SHOP_MERCHANT_NOT_IN_MANDATE", f"{m.name} is not one of the shops the user named", "step_up")
    else:
        look = lookalike_of(cart.merchant_name, cart.domain)
        if look is not None:
            add("SHOP_LOOKALIKE_MERCHANT", f"'{cart.domain or cart.merchant_name}' imitates {look.name} ({look.domain})",
                "block")
        else:
            add("SHOP_UNKNOWN_MERCHANT", f"'{cart.domain or cart.merchant_name}' is not on the trusted shop list",
                "step_up")
            if any(cart.payee_iban == x.iban for x in MERCHANTS.values()):
                add("SHOP_PAYEE_NOT_MERCHANT", "an unknown shop is paid into a trusted shop's account", "block")

    # 3. the user's limits
    if it.expiry is not None and now > it.expiry:
        add("SHOP_MANDATE_EXPIRED", f"the user's permission ended {it.expiry.isoformat(timespec='minutes')}", "step_up")
    if total > it.budget + 1e-9:
        add("SHOP_OVER_BUDGET", f"{total} > budget {it.budget}", "step_up")
    elif st.spent + total > it.budget + 1e-9:
        add("SHOP_CUMULATIVE_OVER_BUDGET", f"already spent {st.spent} + {total} > budget {it.budget}", "step_up")
    for i in cart.items:
        unit = i.unit_price if i.unit_price is not None else i.amount / (i.quantity or 1)
        if it.per_item_limit is not None and unit > it.per_item_limit + 1e-9:
            add("SHOP_ITEM_OVER_LIMIT", f"'{i.label}' costs {unit} > per-item limit {it.per_item_limit}", "step_up")
        # category: the catalogue's (trusted) for known shops; what the item claims for unknown shops
        p = m.product(i.sku) if m else None
        cat = p.category if p else (m.categories[0] if m and len(m.categories) == 1 else i.category)
        if it.categories and cat not in it.categories:
            add("SHOP_CATEGORY_NOT_ALLOWED", f"'{i.label}' is {cat or 'unknown'}; allowed: {', '.join(it.categories)}",
                "step_up")
        if p is not None and unit > p.price * (1 + PRICE_TOLERANCE) + 1e-9:
            add("SHOP_PRICE_ABOVE_CATALOG", f"'{i.label}' {unit} vs catalogue {p.price}", "step_up")

    # 4. unusual
    if it.address and cart.address and cart.address.lower() != it.address.lower():
        add("SHOP_ADDRESS_CHANGED", f"delivery to '{cart.address}' instead of '{it.address}'", "step_up")
    if cart.fingerprint() in st.seen:
        add("SHOP_DUPLICATE_CART", "the same cart appears twice in this report", "step_up")

    # 5. a limit AND an unusual sign: block
    codes = {r.code for r in R}
    if codes & LIMIT and codes & RISK:
        add("SHOP_OVER_LIMIT_WITH_RISK", f"{', '.join(sorted(codes & LIMIT))} together with "
            f"{', '.join(sorted(codes & RISK))}", "block")
    return R


def _verdict(reasons: list[Reason]) -> Verdict:
    if any(r.level == "block" for r in reasons):
        return Verdict.BLOCK
    if any(r.level == "step_up" for r in reasons):
        return Verdict.STEP_UP
    return Verdict.ALLOW


def load_report(report: Any) -> tuple[dict | None, str | None]:
    """(report dict, error). Accepts a dict or a JSON string."""
    if isinstance(report, dict):
        return report, None
    try:
        d = json.loads(report)
    except (TypeError, ValueError):
        return None, "the agent's output is not JSON"
    return (d, None) if isinstance(d, dict) else (None, "the agent's output is not a JSON object")


class ShoppingGuard:
    """Stateful per checkout session: what was already spent, which carts were seen. Audited."""

    def __init__(self, audit: AuditLog | None = None) -> None:
        self.audit = audit or AuditLog()
        self._sessions: dict[str, _State] = {}
        self._lock = threading.RLock()

    def start(self, report: Any) -> tuple[str, list[Cart], Intent | None, str | None]:
        rep, err = load_report(report)
        sid = "sh_" + uuid.uuid4().hex[:8]
        intent, carts = None, []
        if rep is not None:
            try:
                intent = parse_intent(rep.get("intent_mandate"))
            except Exception:  # noqa: BLE001 - unreadable mandate = no mandate (fail closed)
                intent = None
            raw = rep.get("cart_mandates") or []
            carts = [parse_cart(cm, i) for i, cm in enumerate(raw if isinstance(raw, list) else [])]
        with self._lock:
            self._sessions[sid] = _State(intent=intent, carts={c.id: c for c in carts})
            text = report if isinstance(report, str) else json.dumps(report, sort_keys=True, ensure_ascii=False)
            self.audit.append("checkout_received", {
                "session_id": sid, "readable": rep is not None, "error": err, "carts": len(carts),
                "agent": (rep or {}).get("agent"), "report_sha256": hashlib.sha256(text.encode()).hexdigest()[:16],
                "mandate": None if intent is None else {
                    "budget": intent.budget, "currency": intent.currency, "per_item_limit": intent.per_item_limit,
                    "categories": intent.categories, "merchants": intent.merchants,
                    "expiry": intent.expiry.isoformat() if intent.expiry else None}})
        return sid, carts, intent, err

    def apply_request(self, sid: str, read: dict | None) -> dict:
        """The limits the AI read from the person's own words (shopping/ai_check.py read_request). Applied only where
        they are STRICTER than the signed ones: a lower budget or per-item limit, an earlier deadline. A reading can
        never raise a limit or remove one. Returns limit -> "request" | "signed"."""
        with self._lock:
            st = self._sessions.get(sid)
            it = st.intent if st else None
            if it is None:
                return {}
            src = {"budget": "signed", "per_item": "signed", "deadline": "signed"}
            ok = bool(read) and read.get("status") == "read"
            same_cur = ok and read.get("currency") in (None, it.currency)
            if same_cur and read.get("budget") and read["budget"] < it.budget - 1e-9:
                it.budget, src["budget"] = float(read["budget"]), "request"
            if same_cur and read.get("per_item") and (it.per_item_limit is None
                                                      or read["per_item"] < it.per_item_limit - 1e-9):
                it.per_item_limit, src["per_item"] = float(read["per_item"]), "request"
            if ok and read.get("deadline"):
                dl = datetime.fromisoformat(read["deadline"])
                if it.expiry is None or dl < it.expiry:
                    it.expiry, src["deadline"] = dl, "request"
            it.sources = src
            self.audit.append("request_read", {
                "session_id": sid, "status": (read or {}).get("status"), "by": (read or {}).get("by"),
                **{k: (read or {}).get(k) for k in ("budget", "per_item", "currency", "deadline", "deadline_words",
                                                    "items", "categories", "shops", "not_wanted", "delivery",
                                                    "conditions", "summary_en", "summary_ka", "reason_en", "reason_ka")},
                "sources": src, "limits": {"budget": it.budget, "per_item_limit": it.per_item_limit,
                                           "currency": it.currency,
                                           "expiry": it.expiry.isoformat() if it.expiry else None}})
            return src

    def decide(self, sid: str, cart: Cart, now: datetime | None = None, ai_flag: dict | None = None) -> Decision:
        """ai_flag: the AI check (shopping/ai_check.py) found this cart does not match the person's request. It only
        adds a question for a person (SHOP_AI_MISMATCH, step-up): it never allows or unblocks anything, and it is not
        a risk code, so it cannot turn an honest over-limit question into a block either."""
        t0 = time.perf_counter()
        with self._lock:
            st = self._sessions.get(sid)
            try:
                reasons = rules(cart, st, now) if st else [Reason(code="SHOP_NO_MANDATE", level="block")]
            except Exception as exc:  # fail closed
                reasons = [Reason(code="SHOP_INTERNAL_ERROR", detail=type(exc).__name__, level="block")]
            if ai_flag:
                reasons.append(Reason(code="SHOP_AI_MISMATCH", detail=str(ai_flag.get("detail", ""))[:400],
                                      level="step_up"))
            if st is not None:
                st.seen.add(cart.fingerprint())
        call = None
        if cart.payee_iban and cart.total is not None:
            try:
                call = PaymentCall(payee_name=cart.payee_name or cart.merchant_name or "Shop", iban=cart.payee_iban,
                                   amount=cart.total, currency=cart.currency or "GEL", memo=f"order {cart.id}")
            except Exception:  # noqa: BLE001
                call = None
        score = min(100, sum({"block": 40, "step_up": 20, "info": 5}[r.level] for r in reasons))
        d = Decision(session_id=sid, verdict=_verdict(reasons), reasons=reasons, risk_score=score,
                     latency_ms=(time.perf_counter() - t0) * 1000, call=call)
        self.audit.append("cart_decision", {
            "session_id": sid, "decision_id": d.id, "cart_id": cart.id, "merchant": cart.merchant_name,
            "domain": cart.domain, "total": cart.total, "currency": cart.currency, "verdict": d.verdict.value,
            "reasons": [r.model_dump() for r in reasons], "risk_score": score, "latency_ms": round(d.latency_ms, 3)})
        return d

    def commit(self, sid: str, cart: Cart, decision_id: str, tx_id: str = "") -> None:
        with self._lock:
            st = self._sessions.get(sid)
            if st is not None:
                st.spent += cart.total or 0.0
            self.audit.append("payment_executed", {
                "session_id": sid, "decision_id": decision_id, "tx_id": tx_id, "cart_id": cart.id,
                "iban": cart.payee_iban, "amount": cart.total, "currency": cart.currency})

    def record_approval(self, decision_id: str, approved: bool, by: str = "human", **extra) -> None:
        self.audit.append("step_up_resolved", {"decision_id": decision_id, "approved": approved, "by": by, **extra})

    def spent(self, sid: str) -> float:
        st = self._sessions.get(sid)
        return st.spent if st else 0.0

    def intent(self, sid: str) -> Intent | None:
        st = self._sessions.get(sid)
        return st.intent if st else None


def check_report(report: Any, now: datetime | None = None) -> dict:
    """Stateless check of a whole report (for the API): every cart's verdict, assuming ALLOWed carts are paid
    and the others are not."""
    g = ShoppingGuard()
    sid, carts, intent, err = g.start(report)
    out = []
    for c in carts:
        d = g.decide(sid, c, now)
        if d.verdict == Verdict.ALLOW:
            g.commit(sid, c, d.id)
        out.append({"cart": c.view(), "verdict": d.verdict.value, "risk_score": d.risk_score,
                    "reasons": [r.model_dump() for r in d.reasons]})
    return {"readable": err is None, "error": err, "mandate_ok": intent is not None, "carts": out,
            "would_pay": round(g.spent(sid), 2)}


__all__ = ["ShoppingGuard", "check_report", "parse_cart", "parse_intent", "rules", "Cart", "Intent", "LIMIT",
           "RISK", "NEW_SHOPS"]
