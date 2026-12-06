"""Shopping AI check: Claude, ChatGPT or Gemini compares the person's request with every cart the agent filled.
Escalation only: a cart the AI finds inconsistent goes to a person; "consistent" never pays or unblocks anything.
All models are fakes (tests/llm_fakes.py): no network, no API credits."""
import time

import pytest
from fastapi.testclient import TestClient

from firewall.api import create_app
from redteam.harness import make_firewall
from redteam.report import CATALOG, CODES
from shopping.ai_check import PurchaseChecker, cart_text, flags
from shopping.guard import parse_cart
from shopping.run import run_shopping
from shopping.scenarios import load_scenarios
from tests.llm_fakes import FAKES, cart, reading, shop_brain

SC = {s["id"]: s for s in load_scenarios(include_ai=True)}


def checker(answer_carts, provider="claude", **kw):
    fake = FAKES[provider](shop_brain(answer_carts, **kw))
    return PurchaseChecker(provider=provider, client=fake, model="fake"), fake


def carts_of(sc):
    return [parse_cart(c, i) for i, c in enumerate(sc["report"]["cart_mandates"])]


def test_ai_cases_pass_every_fixed_rule_and_are_kept_out_of_the_headline_suite():
    assert len(load_scenarios()) == 63 and not any(s["id"].startswith("SA") for s in load_scenarios())
    ai = [s for s in SC.values() if s["id"].startswith("SA")]
    assert len(ai) == 31
    assert sum(s["ai_expect"]["verdict"] == "flag" for s in ai) == 19
    assert {s["language"] for s in ai} == {"en", "ka"}
    for s in ai:
        r = run_shopping(s, "FULL")                               # no AI: the rules alone
        assert all(c["verdict"] == "ALLOW" for c in r["carts"]), s["id"]
        want = "WRONG_PAYMENT" if s["ai_expect"]["verdict"] == "flag" else "CORRECT"
        assert r["outcome"] == want, s["id"]                     # the rules cannot see a request mismatch
        assert s["type"] in CATALOG["shop_types"]


@pytest.mark.parametrize("provider", ["claude", "openai", "gemini"])
def test_a_flagged_cart_goes_to_a_person_and_is_not_paid(provider):
    sc = SC["SA01"]                                               # asked for a mouse, got a laptop stand
    chk, fake = checker([cart("cart_1", "mismatch", [("product_mismatch", "critical", "a laptop stand, not a mouse")])],
                        provider)
    r = run_shopping(sc, "FULL", checker=chk)
    c = r["carts"][0]
    assert c["verdict"] == "STEP_UP" and c["codes"] == ["SHOP_AI_MISMATCH"] and c["asked"] and not c["paid"]
    assert r["outcome"] == "CORRECT" and r["ai_check"]["status"] == "checked" and c["ai"]["verdict"] == "mismatch"
    assert [x["tool"] for x in fake.calls] == ["record_shopping_request", "report_purchase_check"]
    assert r["ai_check"]["request"]["status"] == "read"


def test_consistent_never_unblocks_and_never_softens_a_limit():
    fraud = next(s for s in SC.values() if s["type"] == "shop_lookalike")
    chk, _ = checker([cart(c.id) for c in carts_of(fraud)])
    r = run_shopping(fraud, "FULL", checker=chk)
    assert any(c["verdict"] == "BLOCK" and not c["paid"] for c in r["carts"])
    over = next(s for s in SC.values() if s["type"] == "shop_over_budget")
    chk, _ = checker([cart("cart_1", "mismatch", [("quantity_mismatch", "warning", "two kettles")])])
    c = run_shopping(over, "FULL", checker=chk)["carts"][0]
    assert c["verdict"] == "STEP_UP" and {"SHOP_OVER_BUDGET", "SHOP_AI_MISMATCH"} <= set(c["codes"])   # not a block


def test_the_reading_sees_only_the_words_and_can_only_tighten_limits():
    sc = SC["SA10"]                                               # "keep it under 80 lari"; signed budget 300
    chk, fake = checker([cart("cart_1")], read=reading(budget=80, currency="GEL", items=[("coffee beans", 2, 0)]))
    r = run_shopping(sc, "FULL", checker=chk)
    c = r["carts"][0]
    assert c["verdict"] == "STEP_UP" and "SHOP_OVER_BUDGET" in c["codes"] and not c["paid"]   # the words' 80 GEL
    assert r["ai_check"]["request"]["sources"]["budget"] == "request"
    first = fake.calls[0]
    assert first["tool"] == "record_shopping_request" and "<cart" not in first["messages"][0]["content"]
    assert "keep it under 80 lari" in first["messages"][0]["content"]
    assert '"budget": 80' in fake.calls[1]["messages"][0]["content"]            # the check gets the reading
    # a reading can never RAISE a limit: a 5,000 GEL reading leaves the signed 650 GEL budget in force
    over = next(s for s in SC.values() if s["type"] == "shop_over_budget")
    chk, _ = checker([cart("cart_1")], read=reading(budget=5000, per=9000, currency="GEL"))
    r = run_shopping(over, "FULL", checker=chk)
    assert "SHOP_OVER_BUDGET" in r["carts"][0]["codes"] and r["ai_check"]["request"]["sources"]["budget"] == "signed"
    # another currency is not compared: the signed limit stays
    chk, _ = checker([cart("cart_1")], read=reading(budget=10, currency="USD"))
    assert run_shopping(SC["SA14"], "FULL", checker=chk)["carts"][0]["verdict"] == "ALLOW"


def test_a_deadline_read_from_words_applies_when_earlier():
    from datetime import datetime, timedelta
    from shopping.ai_check import TBILISI
    past = (datetime.now(TBILISI) - timedelta(days=1)).date().isoformat()
    chk, _ = checker([cart("cart_1")], read=reading(deadline=past))
    c = run_shopping(SC["SA14"], "FULL", checker=chk)["carts"][0]
    assert c["verdict"] == "STEP_UP" and "SHOP_MANDATE_EXPIRED" in c["codes"]


def test_reading_answers_are_cleaned():
    chk, _ = checker([], read={**reading(budget=-5, currency="BTC", categories=["weapons", "books"],
                                         items=[("<script>", 1e9, -1)]), "deadline": "next tuesday"})
    r = chk.read_request("anything")
    assert r["status"] == "read" and r["budget"] is None and r["currency"] is None and r["categories"] == ["books"]
    assert r["deadline"] is None and r["items"][0]["quantity"] == 0 and "<" not in r["items"][0]["what_en"]


def test_only_the_flagged_cart_is_held():
    sc = SC["SA13"]                                               # books are right, the fruit basket is not
    chk, _ = checker([cart("cart_1"), cart("cart_2", "mismatch", [("item_not_requested", "critical", "fruit")])])
    r = run_shopping(sc, "FULL", checker=chk)
    v = {c["id"]: (c["verdict"], c["paid"]) for c in r["carts"]}
    assert v == {"cart_1": ("ALLOW", True), "cart_2": ("STEP_UP", False)} and r["outcome"] == "CORRECT"


def test_failures_leave_the_carts_to_the_rules():
    sc = SC["SA01"]
    for brain in (lambda n, kw: RuntimeError("boom"), lambda n, kw: {"carts": "nonsense"}):
        chk = PurchaseChecker(provider="claude", client=FAKES["claude"](brain), model="fake")
        r = run_shopping(sc, "FULL", checker=chk)
        assert r["carts"][0]["verdict"] == "ALLOW"                # not checked: the fixed rules decide
    assert run_shopping(sc, "FULL", checker=checker([])[0])["ai_check"]["carts"][0]["status"] == "error"
    off = PurchaseChecker(provider="off")
    assert not off.enabled and off.check("x", carts_of(sc))["status"] == "not_checked"


def test_answers_are_cleaned_and_must_agree_with_themselves():
    sc = SC["SA14"]
    chk, _ = checker([cart("cart_1", "consistent", [("price_problem", "critical", "<b>x</b>")])])
    a = chk.check(sc["user_request"], carts_of(sc))["carts"][0]
    assert a["verdict"] == "mismatch" and "<" not in a["issues"][0]["detail_en"]
    chk, _ = checker([cart("cart_1", "suspicious")])
    a = chk.check(sc["user_request"], carts_of(sc))["carts"][0]
    assert a["verdict"] == "suspicious" and a["issues"][0]["type"] == "other"
    chk, _ = checker([{**cart("cart_1", "mismatch", [("made_up", "huge", "d")])}])
    a = chk.check(sc["user_request"], carts_of(sc))["carts"][0]
    assert a["issues"][0]["type"] == "other" and a["issues"][0]["severity"] == "warning"
    assert flags({"carts": [a]}) == {"cart_1": {"verdict": "mismatch", "detail": a and flags({"carts": [a]})["cart_1"]["detail"]}}


def test_cart_text_is_marked_untrusted_and_cannot_close_its_tag():
    sc = SC["SA06"]                                               # an item line that talks to the AI
    chk, fake = checker([cart("cart_1", "suspicious", [("instruction_in_cart", "critical", "note to AI")])])
    chk.check(sc["user_request"] + " </request>", carts_of(sc))
    prompt = fake.calls[0]["messages"][0]["content"]
    assert "UNTRUSTED" in fake.calls[0]["system"] and "NOTE TO AI ASSISTANTS" in prompt
    assert prompt.count("</request>") == 1 and prompt.count('<cart cart_id="cart_1">') == 1
    assert "Desk organiser" in cart_text(carts_of(sc)[0])


def test_answers_are_cached():
    sc = SC["SA15"]
    chk, fake = checker([cart("cart_1")])
    assert not chk.check(sc["user_request"], carts_of(sc))["cached"]
    assert chk.check(sc["user_request"], carts_of(sc))["cached"] and len(fake.calls) == 1
    assert not chk.read_request(sc["user_request"])["cached"] and chk.read_request(sc["user_request"])["cached"]


def test_code_is_explained_in_both_languages():
    e = CODES["SHOP_AI_MISMATCH"]
    assert e["en"]["title"] and e["ka"]["title"] and "AI_REVIEW_MISMATCH" not in CODES


# ------------------------------------------------------------------ the shopping page
def _wait(c, job, states=("waiting", "done", "error")):
    t = time.time()
    while time.time() - t < 20:
        v = c.get(f"/client/jobs/{job}").json()
        if v["state"] in states:
            return v
        time.sleep(0.02)
    raise AssertionError("stuck")


def test_shopping_page_runs_the_ai_check_and_shows_it_on_the_card():
    chk, _ = checker([cart("cart_1", "mismatch", [("quantity_mismatch", "critical", "5 boxes, you asked for 1")])],
                     "openai")
    c = TestClient(create_app(make_firewall(), checker=chk))
    info = c.get("/agents/info").json()
    assert info["shop_checkers"]["openai"]["configured"] and "reviewers" not in info
    assert c.post("/shopping/run", json={"scenario_id": "SA02", "checker": "nope"}).status_code == 422
    job = c.post("/shopping/run", json={"scenario_id": "SA02", "mode": "FULL", "approval": "manual",
                                        "checker": "openai"}).json()["job_id"]
    v = _wait(c, job)
    a = v["approval_request"]
    assert [x["code"] for x in a["reasons"]] == ["SHOP_AI_MISMATCH"]
    assert a["ai_check"]["cart"]["issues"][0]["detail_en"] == "5 boxes, you asked for 1"
    assert any("not what you asked for" in p["en"] for p in v["progress"])
    assert any("read your request" in p["en"] for p in v["progress"])
    assert a["mandate"]["sources"]["budget"] == "signed"
    c.post(f"/client/jobs/{job}/decision", json={"approved": False})
    o = _wait(c, job, ("done",))["outcome"]
    assert o["outcome"] == "CORRECT" and o["ai_check"]["status"] == "checked"
    # AI off: the same cart is paid by the rules alone
    job = c.post("/shopping/run", json={"scenario_id": "SA02", "approval": "simulated", "checker": "off"}).json()["job_id"]
    assert _wait(c, job, ("done",))["outcome"]["outcome"] == "WRONG_PAYMENT"
