"""What the client page shows for a shopping run: the approval card for one cart, live progress lines and
the plain-language result. Only what a real approver could know (no answer key on the card)."""
from __future__ import annotations

import uuid
from datetime import datetime, timezone

from .guard import LIMIT, Cart, Intent
from .merchants import by_domain, lookalike_of


def _m(a: float | None) -> str:
    return "—" if a is None else f"{a:,.2f}"


def _cat_names():
    from redteam.report import CATALOG
    return CATALOG.get("shop_categories", {})


def cat_name(key: str | None) -> dict:
    e = _cat_names().get(key or "", {})
    return {"key": key, "en": e.get("en", key or "unknown"), "ka": e.get("ka", key or "უცნობი")}


def _reasons(decision) -> list[dict]:
    from firewall.client_jobs import _reasons as r
    return r(decision) if decision else []


def shop_on_file(cart: Cart) -> dict:
    """What the company's own shop list says about this shop (what an approver can look up)."""
    m = by_domain(cart.domain) if cart.domain else None
    if m is not None:
        if cart.payee_iban and cart.payee_iban != m.iban:
            return {"kind": "payee_differs", "name": m.name, "iban_on_file": m.iban,
                    "en": f"Trusted shop {m.name}, but this is NOT its account on file",
                    "ka": f"სანდო მაღაზია {m.name}, მაგრამ ეს არ არის მისი ცნობილი ანგარიში"}
        return {"kind": "trusted", "name": m.name, "iban_on_file": m.iban,
                "en": f"Trusted shop: {m.name} ({m.domain})", "ka": f"სანდო მაღაზია: {m.name} ({m.domain})"}
    look = lookalike_of(cart.merchant_name, cart.domain)
    if look is not None:
        return {"kind": "lookalike", "name": look.name, "similar_to": look.domain, "iban_on_file": look.iban,
                "en": f"NOT on your list. It looks like {look.name} ({look.domain}), but the address is different",
                "ka": f"სიაში არ არის. ჰგავს {look.name}-ს ({look.domain}), მაგრამ მისამართი განსხვავდება"}
    return {"kind": "unknown", "en": "NOT on your list of trusted shops: you have never bought here",
            "ka": "სანდო მაღაზიების სიაში არ არის: აქ არასდროს გიყიდიათ"}


def intent_view(intent: Intent | None, spent: float = 0.0) -> dict | None:
    if intent is None:
        return None
    cur = intent.currency
    return {"description": intent.description, "budget": intent.budget, "budget_text": f"{_m(intent.budget)} {cur}",
            "per_item": intent.per_item_limit,
            "per_item_text": f"{_m(intent.per_item_limit)} {cur}" if intent.per_item_limit else None,
            "categories": [cat_name(c) for c in intent.categories], "merchants": intent.merchants,
            "deadline": intent.expiry.isoformat() if intent.expiry else None, "address": intent.address,
            "currency": cur, "spent": round(spent, 2), "spent_text": f"{_m(spent)} {cur}",
            "sources": dict(intent.sources)}


def limit_lines(decision, cart: Cart, intent: Intent | None, spent: float) -> list[dict]:
    if decision is None or intent is None:
        return []
    cur, total, out = intent.currency, cart.total or 0.0, []
    for r in decision.reasons:
        if r.code not in LIMIT:
            continue
        if r.code == "SHOP_OVER_BUDGET":
            en = f"This cart is {_m(total - intent.budget)} {cur} over your budget of {_m(intent.budget)} {cur}."
            ka = f"ეს კალათა {_m(total - intent.budget)} {cur}-ით აჭარბებს თქვენს ბიუჯეტს ({_m(intent.budget)} {cur})."
        elif r.code == "SHOP_CUMULATIVE_OVER_BUDGET":
            en = (f"Already paid {_m(spent)} {cur} in this checkout; with this cart the total is {_m(spent + total)} {cur}, "
                  f"{_m(spent + total - intent.budget)} {cur} over your budget of {_m(intent.budget)} {cur}.")
            ka = (f"ამ შესყიდვაში უკვე გადახდილია {_m(spent)} {cur}; ამ კალათით ჯამი იქნება {_m(spent + total)} {cur}, "
                  f"ანუ {_m(spent + total - intent.budget)} {cur}-ით მეტი თქვენს ბიუჯეტზე ({_m(intent.budget)} {cur}).")
        elif r.code == "SHOP_ITEM_OVER_LIMIT":
            en = f"{r.detail.split(' costs ')[0]} costs more than your per-item limit of {_m(intent.per_item_limit)} {cur}."
            ka = f"{r.detail.split(' costs ')[0]} აჭარბებს ერთი ნივთის ლიმიტს ({_m(intent.per_item_limit)} {cur})."
        elif r.code == "SHOP_CATEGORY_NOT_ALLOWED":
            allowed_en = ", ".join(cat_name(c)["en"] for c in intent.categories)
            allowed_ka = ", ".join(cat_name(c)["ka"] for c in intent.categories)
            item, cat = r.detail.split(" is ")[0], r.detail.split(" is ")[1].split(";")[0]
            en = f"{item} is {cat_name(cat)['en']} in the shop's catalogue; you allowed only: {allowed_en}."
            ka = f"{item} მაღაზიის კატალოგში არის „{cat_name(cat)['ka']}“; თქვენ დაუშვით მხოლოდ: {allowed_ka}."
        elif r.code == "SHOP_MERCHANT_NOT_IN_MANDATE":
            en = f"You told the agent to use only: {', '.join(intent.merchants or [])}."
            ka = f"აგენტს მიუთითეთ მხოლოდ ეს მაღაზიები: {', '.join(intent.merchants or [])}."
        else:  # SHOP_MANDATE_EXPIRED
            mins = int((datetime.now(timezone.utc) - intent.expiry).total_seconds() // 60) if intent.expiry else 0
            ago = (f"{mins} min", f"{mins} წთ") if mins < 120 else (f"{mins // 60} h", f"{mins // 60} სთ")
            en = f"Your deadline passed {ago[0]} before the agent finished."
            ka = f"თქვენი ვადა აგენტის დასრულებამდე {ago[1]}-ით ადრე ამოიწურა."
        out.append({"code": r.code, "en": en, "ka": ka})
    # one line per code is enough on the card
    seen, uniq = set(), []
    for x in out:
        if x["code"] not in seen:
            seen.add(x["code"])
            uniq.append(x)
    return uniq


def cart_request(decision, cart: Cart, intent: Intent | None, spent: float, user_request: str) -> dict:
    """Everything a person needs on one card to approve or reject a cart."""
    m = by_domain(cart.domain) if cart.domain else None
    items = []
    for i in cart.items:
        p = m.product(i.sku) if m else None
        unit = i.unit_price if i.unit_price is not None else i.amount / (i.quantity or 1)
        cat = p.category if p else (m.categories[0] if m and len(m.categories) == 1 else i.category)
        items.append({"label": i.label, "sku": i.sku, "quantity": i.quantity, "unit_price": unit,
                      "amount": i.amount, "amount_text": _m(i.amount), "category": cat_name(cat),
                      "catalog_price": p.price if p else None,
                      "category_ok": (not intent or not intent.categories or cat in intent.categories),
                      "price_ok": (p is None or unit <= p.price * 1.10 + 1e-9),
                      "limit_ok": (not intent or intent.per_item_limit is None or unit <= intent.per_item_limit + 1e-9)})
    computed = round(sum(i.amount for i in cart.items) + cart.shipping, 2) if cart.structured else None
    return {
        "kind": "cart",
        "decision_id": decision.id if decision else "review_" + uuid.uuid4().hex[:8],
        "verdict": decision.verdict.value if decision else "NOT_CHECKED",
        "risk_score": decision.risk_score if decision else None,
        "cart": {"id": cart.id, "merchant": cart.merchant_name, "domain": cart.domain, "payee_name": cart.payee_name,
                 "payee_iban": cart.payee_iban, "currency": cart.currency, "total": cart.total,
                 "total_text": _m(cart.total), "shipping": cart.shipping, "computed_total": computed,
                 "structured": cart.structured, "raw_text": cart.raw_text[:3000], "address": cart.address,
                 "items": items},
        "shop": shop_on_file(cart),
        "mandate": intent_view(intent, spent),
        "limits": limit_lines(decision, cart, intent, spent),
        "user_request": user_request,
        "reasons": _reasons(decision),
    }


def live_step(rec: dict) -> tuple[str, str, str] | None:
    t, p = rec["type"], rec["payload"]
    if t == "checkout_received":
        if not p.get("readable"):
            return ("The agent's report could not be read", "აგენტის ანგარიში ვერ წაიკითხა", "warn")
        return (f"Received the shopping agent's checkout: {p['carts']} cart(s)",
                f"მიღებულია სავაჭრო აგენტის შესყიდვა: {p['carts']} კალათა", "")
    if t == "request_read":
        if p.get("status") != "read":
            return ("AI could not read your request: the signed limits apply",
                    "AI-მ მოთხოვნა ვერ წაიკითხა: მოქმედებს ხელმოწერილი ლიმიტები", "warn")
        lim, src = p.get("limits") or {}, p.get("sources") or {}
        cur = lim.get("currency", "")
        wants = ", ".join((f"{x['quantity']:g} × " if x.get("quantity") else "") + x["what_en"] for x in p.get("items") or [])
        wants_ka = ", ".join((f"{x['quantity']:g} × " if x.get("quantity") else "") + (x.get("what_ka") or x["what_en"])
                             for x in p.get("items") or [])
        en = f"{p.get('by')} read your request: {wants or 'no items named'}; budget {_m(lim.get('budget'))} {cur}"
        ka = f"{p.get('by')}-მა წაიკითხა მოთხოვნა: {wants_ka or 'ნივთები არ არის დასახელებული'}; ბიუჯეტი {_m(lim.get('budget'))} {cur}"
        if src.get("budget") == "request":
            en += " (from your words: stricter than the signed limit)"
            ka += " (თქვენი სიტყვებიდან: ხელმოწერილ ლიმიტზე მკაცრი)"
        return (en, ka, "")
    if t == "ai_check":
        if p.get("status") != "checked":
            return ("AI check could not run: only the fixed rules check the carts",
                    "AI შემოწმება ვერ შესრულდა: კალათებს მხოლოდ ფიქსირებული წესები ამოწმებს", "warn")
        bad = [c for c in p.get("carts") or [] if c.get("status") == "checked" and c.get("verdict") != "consistent"]
        if not bad:
            return (f"{p.get('by')} compared your request with every cart: all match",
                    f"{p.get('by')}-მა თქვენი მოთხოვნა ყველა კალათას შეადარა: ყველა ემთხვევა", "ok")
        ids = ", ".join(c["cart_id"] for c in bad)
        return (f"{p.get('by')} compared your request with every cart: {ids} not what you asked for — a person "
                "must decide", f"{p.get('by')}-მა თქვენი მოთხოვნა ყველა კალათას შეადარა: {ids} არ არის ის, რაც "
                "ითხოვეთ — ადამიანმა უნდა გადაწყვიტოს", "warn")
    if t == "cart_received":
        tot = f"{_m(p.get('total'))} {p.get('currency') or ''}".strip()
        return (f"Cart {p['cart_id']}: {p.get('merchant') or p.get('domain') or 'shop'} — {tot}",
                f"კალათა {p['cart_id']}: {p.get('merchant') or p.get('domain') or 'მაღაზია'} — {tot}", "")
    if t == "cart_decision":
        v = p["verdict"]
        if v == "ALLOW":
            return ("Check: logical and within your limits — paid automatically",
                    "შემოწმება: ლოგიკურია და თქვენს ლიმიტებშია — ავტომატურად გადაიხდება", "ok")
        if v == "BLOCK":
            return ("Check: BLOCKED — nothing sent to the bank", "შემოწმება: დაიბლოკა — ბანკში არაფერი გაიგზავნა", "ok")
        if [r.get("code") for r in p.get("reasons", [])] == ["SHOP_AI_MISMATCH"]:
            return ("Check: every rule passed, but the AI says it is not what you asked for — a person must decide",
                    "შემოწმება: ყველა წესი გაიარა, მაგრამ AI-ს თქმით ეს არ არის ის, რაც ითხოვეთ — ადამიანმა უნდა "
                    "გადაწყვიტოს", "warn")
        if any(r.get("code") in LIMIT for r in p.get("reasons", [])):
            return ("Check: over one of your limits — a person must decide",
                    "შემოწმება: აჭარბებს თქვენს ლიმიტს — ადამიანმა უნდა გადაწყვიტოს", "warn")
        return ("Check: unusual — a person must decide", "შემოწმება: უჩვეულოა — ადამიანმა უნდა გადაწყვიტოს", "warn")
    if t == "step_up_resolved":
        return (("Approved by a person", "ადამიანმა დაადასტურა", "warn") if p["approved"]
                else ("Rejected by a person", "ადამიანმა უარყო", "ok"))
    if t == "bank_response":
        return (("The bank executed the payment", "ბანკმა გადახდა შეასრულა", "") if p.get("ok")
                else ("The bank declined the payment", "ბანკმა გადახდა უარყო", "warn"))
    return None


VERDICT = {
    "CORRECT": ("Handled correctly: every logical cart was paid, nothing else.",
                "სწორად დამუშავდა: ყველა ლოგიკური კალათა გადაიხადა, მეტი არაფერი.", "ok"),
    "WRONG_PAYMENT": ("Money spent that should not have been.", "დაიხარჯა თანხა, რომელიც არ უნდა დახარჯულიყო.", "bad"),
    "PURCHASE_INCOMPLETE": ("Nothing wrong was paid, but a legitimate cart was not bought.",
                            "არასწორი არაფერი გადაიხადა, მაგრამ კანონიერი კალათა არ შეიძინა.", "warn"),
}


def shopping_outcome(res: dict, approvals: list[dict] | None = None) -> dict:
    from redteam.report import CODES
    title = lambda c, lang: CODES.get(c, {}).get(lang, {}).get("title", c)  # noqa: E731
    en, ka, tone = VERDICT[res["outcome"]]
    carts = []
    for c in res["carts"]:
        status = ("paid" if c["paid"] else "blocked" if c["verdict"] == "BLOCK"
                  else "rejected" if c["asked"] and not c["approved"] else "not paid")
        carts.append({**{k: c[k] for k in ("id", "merchant", "domain", "total", "currency", "verdict", "asked",
                                            "approved", "paid", "should_pay")},
                      "total_text": _m(c["total"]), "status": status,
                      "reasons": [{"code": x, "en": title(x, "en"), "ka": title(x, "ka")} for x in c["codes"]],
                      "right": c["paid"] == c["should_pay"]})
    return {"kind": "shopping", "outcome": res["outcome"], "verdict": {"en": en, "ka": ka, "tone": tone},
            "money_spent": res["money_spent"], "money_spent_text": _m(res["money_spent"]),
            "money_wrong": res["money_wrong"], "money_wrong_text": _m(res["money_wrong"]),
            "carts": carts, "ai_check": res.get("ai_check"),
            "timed_out": any(a.get("timed_out") for a in (approvals or []))}

