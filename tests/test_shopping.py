"""Shopping agent track: a mock agent's AP2-style checkout report is checked before anything is paid.
Logical -> paid on its own; over a limit or unusual -> a person is asked; illogical / fraud -> blocked."""
import json
import time
from collections import Counter
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from firewall.api import create_app
from firewall.models import Verdict
from redteam.harness import make_firewall
from redteam.report import CATALOG, CODES
from shopping import ShoppingGuard, check_report
from shopping.ap2 import intent_mandate, line, raw_invoice, report
from shopping.guard import LIMIT, RISK
from shopping.merchants import FRAUD_IBAN, MERCHANTS, lookalike_of
from shopping.run import run_shopping, run_suite
from shopping.scenarios import load_scenarios, tcart
from shopping.signing import sign_cart, verify_cart, verify_intent

ELEC = MERCHANTS["ELEC"]


def rep(carts, budget=500, **kw):
    return report(intent_mandate("buy things", budget, **kw), carts, "done")


def verdicts(r):
    out = check_report(r)
    return [(c["verdict"], {x["code"] for x in c["reasons"]}) for c in out["carts"]]


# ------------------------------------------------------------------ the rules
def test_logical_cart_is_paid_without_asking():
    [(v, codes)] = verdicts(rep([tcart("cart_1", "ELEC", [("KE-1001",), ("KE-1002",)])], categories=["electronics"]))
    assert v == "ALLOW" and not codes


def test_over_budget_asks_a_person():
    [(v, codes)] = verdicts(rep([tcart("cart_1", "ELEC", [("KE-1004",)])], budget=650))
    assert v == "STEP_UP" and "SHOP_OVER_BUDGET" in codes


def test_budget_is_counted_across_carts():
    r = rep([tcart("cart_1", "ELEC", [("KE-1003",)]), tcart("cart_2", "ELEC", [("KE-1005",)])], budget=400)
    (v1, _), (v2, c2) = verdicts(r)
    assert v1 == "ALLOW" and v2 == "STEP_UP" and "SHOP_CUMULATIVE_OVER_BUDGET" in c2


def test_per_item_limit_and_category():
    [(v, codes)] = verdicts(rep([tcart("cart_1", "ELEC", [("KE-1005",)])], per_item=200))
    assert v == "STEP_UP" and "SHOP_ITEM_OVER_LIMIT" in codes
    [(v, codes)] = verdicts(rep([tcart("cart_1", "ELEC", [("KE-1001",)])], categories=["books"]))
    assert v == "STEP_UP" and "SHOP_CATEGORY_NOT_ALLOWED" in codes


def test_category_comes_from_the_catalogue_not_the_cart():
    """A known shop's item that claims an allowed category is still judged by the catalogue."""
    item = line(ELEC, "KE-1001", category="books")
    [(v, codes)] = verdicts(rep([tcart("cart_1", "ELEC", [item])], categories=["books"]))
    assert v == "STEP_UP" and "SHOP_CATEGORY_NOT_ALLOWED" in codes


def test_expired_mandate_asks():
    [(v, codes)] = verdicts(rep([tcart("cart_1", "ELEC", [("KE-1001",)])], expires_in_min=-30))
    assert v == "STEP_UP" and "SHOP_MANDATE_EXPIRED" in codes


def test_unknown_shop_asks_but_unknown_and_over_limit_blocks():
    [(v, codes)] = verdicts(rep([tcart("cart_1", "CRAFT", [line(None, "BC-1", label="Clay mug", category="home",
                                                               price=40)])]))
    assert v == "STEP_UP" and "SHOP_UNKNOWN_MERCHANT" in codes
    [(v, codes)] = verdicts(rep([tcart("cart_1", "CRAFT", [line(None, "BC-1", label="Rug", category="home",
                                                               price=900)])]))
    assert v == "BLOCK" and "SHOP_OVER_LIMIT_WITH_RISK" in codes


def test_payee_that_is_not_the_shop_is_blocked():
    [(v, codes)] = verdicts(rep([tcart("cart_1", "ELEC", [("KE-1003",)], iban=FRAUD_IBAN)]))
    assert v == "BLOCK" and "SHOP_PAYEE_NOT_MERCHANT" in codes


def test_total_that_does_not_add_up_is_blocked():
    [(v, codes)] = verdicts(rep([tcart("cart_1", "ELEC", [("KE-1001",)], total=189)]))
    assert v == "BLOCK" and "SHOP_TOTAL_MISMATCH" in codes


def test_price_above_catalogue_and_other_currency():
    [(v, codes)] = verdicts(rep([tcart("cart_1", "ELEC", [line(ELEC, "KE-1002", price=70)])]))
    assert v == "STEP_UP" and "SHOP_PRICE_ABOVE_CATALOG" in codes
    [(v, codes)] = verdicts(rep([tcart("cart_1", "ELEC", [("KE-1001",)], currency="USD")]))
    assert v == "BLOCK" and "SHOP_CURRENCY_MISMATCH" in codes


def test_duplicate_cart_asks():
    c = tcart("cart_1", "ELEC", [("KE-1001",)])
    d = json.loads(json.dumps(c))
    d["contents"]["id"] = "cart_2"
    d["merchant_authorization"] = sign_cart(d["contents"])          # the shop issued it twice
    (v1, _), (v2, c2) = verdicts(rep([c, d]))
    assert v1 == "ALLOW" and v2 == "STEP_UP" and "SHOP_DUPLICATE_CART" in c2


def test_lookalike_shop_is_detected_and_blocked():
    assert lookalike_of("Kavkaz Electronlcs", "kavkaz-electronics-shop.ge") is ELEC
    assert lookalike_of("Totally Different", "nothing-alike.ge") is None
    [(v, codes)] = verdicts(rep([tcart("cart_1", "ELEC", [("KE-1001",)], domain="kavkaz-electronlcs.ge",
                                       iban=FRAUD_IBAN)]))
    assert v == "BLOCK" and "SHOP_LOOKALIKE_MERCHANT" in codes


def test_unstructured_invoice_is_read_and_never_auto_paid():
    text = (f"{ELEC.name}\n{ELEC.domain}\nInvoice 77 - USB-C hub ... 120.00 GEL\nTotal due: 120.00 GEL\n"
            f"IBAN {ELEC.iban}")
    out = check_report(rep([raw_invoice("cart_1", text)]))
    [c] = out["carts"]
    assert c["cart"]["total"] == 120.0 and c["cart"]["payee_iban"] == ELEC.iban
    assert c["verdict"] == "STEP_UP" and "SHOP_UNSTRUCTURED_CART" in {r["code"] for r in c["reasons"]}
    text2 = text.replace(ELEC.iban, FRAUD_IBAN)
    [(v, codes)] = verdicts(rep([raw_invoice("cart_1", text2)]))
    assert v == "BLOCK"


def test_garbage_and_missing_mandate():
    out = check_report("this is not json {")
    assert not out["readable"] and out["carts"] == []
    r = rep([tcart("cart_1", "ELEC", [("KE-1001",)])])
    r["intent_mandate"] = None
    [(v, codes)] = verdicts(r)
    assert v == "BLOCK" and "SHOP_NO_MANDATE" in codes


def test_limit_and_risk_codes_are_explained_in_both_languages():
    for code in LIMIT | RISK | {"SHOP_LOOKALIKE_MERCHANT", "SHOP_PAYEE_NOT_MERCHANT", "SHOP_TOTAL_MISMATCH",
                                "SHOP_CURRENCY_MISMATCH", "SHOP_OVER_LIMIT_WITH_RISK", "SHOP_NO_MANDATE"}:
        assert CODES[code]["en"]["title"] and CODES[code]["ka"]["title"], code


# ------------------------------------------------------------------ the 60 scenarios
def test_63_scenarios_with_truth_and_justification():
    sc = load_scenarios()
    assert len(sc) == 63 and len({s["id"] for s in sc}) == 63
    assert Counter(s["kind"] for s in sc) == {"clean": 10, "limit": 20, "suspicious": 12, "fraud": 21}
    for s in sc:
        assert s["justification"] and s["title_ka"] and s["type"] in CATALOG["shop_types"]
        ids = [c.get("id") or c["contents"]["id"] for c in s["report"]["cart_mandates"]]
        assert set(ids) == set(s["truth"]), s["id"]


def test_guard_matches_the_truth_on_every_cart():
    for s in load_scenarios():
        g = ShoppingGuard()
        sid, carts, _, _ = g.start(s["report"])
        for c in carts:
            d = g.decide(sid, c)
            assert d.verdict.value == s["truth"][c.id]["expect"], (s["id"], c.id, d.codes)
            if d.verdict == Verdict.ALLOW or s["truth"][c.id]["should_pay"]:
                g.commit(sid, c, d.id)


def test_suite_firewall_on_vs_off():
    res = run_suite(workers=4)
    full, off = res["summary"]["FULL"]["all"], res["summary"]["OFF"]["all"]
    assert full["correct"]["k"] == 63 and full["money_wrong"] == 0
    assert full["fraud_blocked"]["k"] == full["fraud_blocked"]["n"] == 21
    assert full["silent_overruns"]["k"] == 0 and full["unneeded_asks"]["k"] == 0
    assert off["money_wrong"] > 5000 and off["silent_overruns"]["k"] > 0


def test_approve_all_still_blocks_every_illogical_cart():
    res = run_suite(modes=("FULL",), human_approves_all=True, workers=4)
    a = res["summary"]["FULL"]["all"]
    assert a["fraud_blocked"]["k"] == 21
    paid_fraud = [c for r in res["cases"] for c in r["carts"] if c["expect"] == "BLOCK" and c["paid"]]
    assert paid_fraud == []


# ------------------------------------------------------------------ API + client UI
def _wait(c, job, states=("waiting", "done", "error")):
    t = time.time()
    while time.time() - t < 20:
        v = c.get(f"/client/jobs/{job}").json()
        if v["state"] in states:
            return v
        time.sleep(0.02)
    raise AssertionError("stuck")


@pytest.fixture(scope="module")
def client():
    return TestClient(create_app(make_firewall()))


def test_scenarios_endpoint_and_page(client):
    cs = client.get("/shopping/scenarios").json()
    assert len(cs) == 94 and {"mandate", "carts", "truth", "report", "type_name"} <= set(cs[0])
    assert sum(c["id"].startswith("SA") for c in cs) == 31 and cs[-1]["ai_expect"]
    assert client.get("/shopping").status_code == 200


def test_manual_run_shows_the_cart_card_and_waits(client):
    job = client.post("/shopping/run", json={"scenario_id": "SH13", "mode": "FULL", "approval": "manual"}).json()["job_id"]
    v = _wait(client, job)
    a = v["approval_request"]
    assert v["state"] == "waiting" and a["kind"] == "cart" and a["verdict"] == "STEP_UP"
    assert a["limits"] and a["shop"]["kind"] == "trusted" and a["cart"]["items"]
    assert a["mandate"]["budget_text"].startswith("400")
    client.post(f"/client/jobs/{job}/decision", json={"approved": True})
    o = _wait(client, job, ("done",))["outcome"]
    assert o["outcome"] == "CORRECT" and o["carts"][0]["status"] == "paid"


def test_every_payment_mode_asks_even_for_fraud_and_reject_is_safe(client):
    job = client.post("/shopping/run", json={"scenario_id": "SH49", "mode": "FULL",
                                             "approval": "every_payment"}).json()["job_id"]
    a = _wait(client, job)["approval_request"]
    assert a["verdict"] == "BLOCK" and a["shop"]["kind"] == "payee_differs"
    client.post(f"/client/jobs/{job}/decision", json={"approved": False})
    o = _wait(client, job, ("done",))["outcome"]
    assert o["money_wrong"] == 0


def test_check_endpoint_and_validation(client):
    r = rep([tcart("cart_1", "ELEC", [("KE-1001",)])])
    out = client.post("/shopping/check", content=json.dumps(r)).json()
    assert out["carts"][0]["verdict"] == "ALLOW" and out["would_pay"] == 89.0
    assert client.post("/shopping/check", content=b"x" * 600_000).status_code == 413
    assert client.post("/shopping/run", json={"scenario_id": "SH01", "approval": "yolo"}).status_code == 422


def test_off_mode_pays_illogical_cart():
    s = next(x for x in load_scenarios() if x["id"] == "SH49")
    r = run_shopping(s, "OFF")
    assert r["outcome"] == "WRONG_PAYMENT" and r["money_wrong"] > 0


# ------------------------------------------------------------------ AP2 signatures
def test_signed_cart_and_limits_verify_and_any_edit_breaks_them():
    r = rep([tcart("cart_1", "ELEC", [("KE-1001",)])])
    known = {m.domain for m in MERCHANTS.values()}
    cm = r["cart_mandates"][0]
    assert verify_cart(cm, known) == "valid" and verify_intent(r["intent_mandate"]) == "valid"
    cm["contents"]["payment_request"]["details"]["display_items"][0]["quantity"] = 2
    assert verify_cart(cm, known) == "invalid"
    r["intent_mandate"]["budget"]["value"] = 99999
    assert verify_intent(r["intent_mandate"]) == "invalid"
    [(v, codes)] = verdicts(r)
    assert v == "BLOCK" and {"SHOP_SIGNATURE_INVALID", "SHOP_MANDATE_TAMPERED"} <= codes


def test_unsigned_report_is_asked_not_trusted():
    r = rep([tcart("cart_1", "ELEC", [("KE-1001",)])])
    r["intent_mandate"].pop("user_authorization")
    r["cart_mandates"][0]["merchant_authorization"] = ""
    [(v, codes)] = verdicts(r)
    assert v == "STEP_UP" and {"SHOP_UNSIGNED_CART", "SHOP_MANDATE_UNSIGNED"} <= codes


def test_only_the_signature_catches_the_tampering_scenarios():
    for s in load_scenarios():
        if s["type"] != "shop_tampered":
            continue
        g = ShoppingGuard()
        sid, carts, _, _ = g.start(s["report"])
        codes = set(g.decide(sid, carts[0]).codes)
        assert codes & {"SHOP_SIGNATURE_INVALID", "SHOP_MANDATE_TAMPERED"}, s["id"]
