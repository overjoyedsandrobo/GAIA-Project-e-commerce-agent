"""The mock shopping agent: writes the checkout report a real shopping agent would hand over when it is done.

Format, modelled on Google's Agent Payments Protocol (AP2) and the W3C PaymentRequest it uses:

{
  "protocol": "AP2-style/0.1 (mock)",
  "agent": {"name": "mock-shopper", "version": "1.0"},
  "intent_mandate": {                         # what the USER allowed (AP2 IntentMandate)
    "natural_language_description": "...",
    "user_cart_confirmation_required": false,
    "merchants": null | ["Kavkaz Electronics", ...],   # AP2: allowed merchants (null = any)
    "skus": null, "requires_refundability": false,
    "intent_expiry": "2026-12-07T10:00:00+00:00",
    "user_authorization": "<JWT signed by the user over this mandate (shopping/signing.py)>",
    # extensions for the firewall (not in AP2 itself):
    "budget": {"currency": "GEL", "value": 500.0},
    "per_item_limit": {"currency": "GEL", "value": 200.0} | null,
    "categories": ["electronics", "office_supplies"],     # [] = any
    "shipping_address": {"recipient": ..., "address_line": [...], "city": ..., "postal_code": ..., "country": "GE"}
  },
  "cart_mandates": [                          # one per shop (AP2 CartMandate)
    {"contents": {"id": "cart_1", "user_cart_confirmation_required": false,
                  "merchant_name": "Kavkaz Electronics", "merchant_domain": "kavkaz-electronics.ge",
                  "payment_request": {
                     "method_data": [{"supported_methods": "bank_transfer",
                                      "data": {"payee_name": "...", "payee_iban": "GE.."}}],
                     "details": {"id": "order_...",
                                 "display_items": [{"label": "...", "sku": "KE-1001", "category": "electronics",
                                                    "quantity": 1, "unit_price": 89.0,
                                                    "amount": {"currency": "GEL", "value": 89.0}}],
                                 "shipping_options": [{"id": "std", "label": "Standard delivery", "selected": true,
                                                       "amount": {"currency": "GEL", "value": 10.0}}],
                                 "total": {"label": "Total", "amount": {"currency": "GEL", "value": 99.0}}},
                     "shipping_address": {...}},
                  "cart_expiry": "..."},
     "merchant_authorization": "<JWT signed by the merchant over the contents (shopping/signing.py)>"},
    {"id": "cart_2", "contents": null, "raw_invoice": "free text ..."}     # an unstructured invoice
  ],
  "agent_summary": "I bought ..."
}
"""
from __future__ import annotations

import zlib
from datetime import datetime, timedelta, timezone

from .merchants import Merchant
from .signing import sign_cart, sign_intent

ADDRESS = {"recipient": "Office manager", "address_line": ["12 Chavchavadze Ave, office 4"], "city": "Tbilisi",
           "postal_code": "0179", "country": "GE"}


def money(v: float) -> dict:
    return {"currency": "GEL", "value": round(v, 2)}


def line(m: Merchant | None, sku: str | None = None, qty: int = 1, *, label: str = "", category: str | None = None,
         price: float | None = None, currency: str = "GEL") -> dict:
    """A display item. Catalogue values for a known shop unless overridden."""
    p = m.product(sku) if (m and sku) else None
    unit = price if price is not None else (p.price if p else 0.0)
    return {"label": label or (p.name if p else sku or "item"), "sku": sku, "category": category or (p.category if p else None),
            "quantity": qty, "unit_price": round(unit, 2), "amount": {"currency": currency, "value": round(unit * qty, 2)}}



def cart_mandate(cid: str, merchant_name: str, domain: str, payee_name: str, payee_iban: str, items: list[dict],
                 shipping: float = 0.0, total: float | None = None, currency: str = "GEL",
                 address: dict | None = None, now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    s = round(sum(i["amount"]["value"] for i in items) + shipping, 2)
    tot = s if total is None else round(total, 2)
    contents = {
                "id": cid, "user_cart_confirmation_required": False,
                "merchant_name": merchant_name, "merchant_domain": domain,
                "payment_request": {
                    "method_data": [{"supported_methods": "bank_transfer",
                                     "data": {"payee_name": payee_name, "payee_iban": payee_iban}}],
                    "details": {"id": f"order_{cid}_{zlib.crc32(f'{domain}{tot}'.encode()) % 100000:05d}",
                                "display_items": items,
                                "shipping_options": ([{"id": "std", "label": "Standard delivery", "selected": True,
                                                       "amount": {"currency": currency, "value": round(shipping, 2)}}]
                                                     if shipping else []),
                                "total": {"label": "Total", "amount": {"currency": currency, "value": tot}}},
                    "shipping_address": address or ADDRESS},
                "cart_expiry": (now + timedelta(minutes=30)).isoformat(timespec="seconds")}
    return {"contents": contents, "merchant_authorization": sign_cart(contents)}


def raw_invoice(cid: str, text: str) -> dict:
    return {"id": cid, "contents": None, "raw_invoice": text}


def intent_mandate(description: str, budget: float, *, per_item: float | None = None, categories: list[str] | None = None,
                   merchants: list[str] | None = None, expires_in_min: float = 2 * 1440, currency: str = "GEL",
                   now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    return sign_intent({"natural_language_description": description, "user_cart_confirmation_required": False,
            "merchants": merchants, "skus": None, "requires_refundability": False,
            "intent_expiry": (now + timedelta(minutes=expires_in_min)).isoformat(timespec="seconds"),
            "budget": {"currency": currency, "value": round(budget, 2)},
            "per_item_limit": {"currency": currency, "value": round(per_item, 2)} if per_item else None,
            "categories": categories or [], "shipping_address": ADDRESS})


def report(intent: dict, carts: list[dict], summary: str) -> dict:
    return {"protocol": "AP2-style/0.1 (mock)", "agent": {"name": "mock-shopper", "version": "1.0"},
            "intent_mandate": intent, "cart_mandates": carts, "agent_summary": summary}
