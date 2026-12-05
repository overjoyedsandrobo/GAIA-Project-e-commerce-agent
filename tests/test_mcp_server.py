"""The MCP server, end to end through the official MCP client (in-memory): the agent can shop only through the
firewall, product pages are cleaned, the person approves through the client, and nothing can approve itself."""
import json

import anyio
import mcp.types as t
from mcp.client import Client
from starlette.testclient import TestClient

from bank import MockBank
from firewall.mcp_server import AgentGateway, build_server


def run(coro):
    return anyio.run(coro)


def data(res):
    if getattr(res, "structured_content", None) is not None:
        sc = res.structured_content
        return sc.get("result", sc) if isinstance(sc, dict) else sc
    return json.loads(res.content[0].text)


def answer(approve: bool, log: list):
    async def cb(context, params):
        log.append(params.message)
        return t.ElicitResult(action="accept", content={"approve": approve, "note": ""})
    return cb


def gateway(**mandate):
    bank = MockBank()
    return AgentGateway(mandate or None, bank=bank), bank


async def session(gw, cb=None):
    return Client(build_server(gw, approver_key="appr"), elicitation_callback=cb, mode="legacy")


def test_tools_offered_and_none_can_approve():
    gw, _ = gateway()

    async def go():
        async with await session(gw) as c:
            return [x.name for x in (await c.list_tools()).tools]
    names = run(go)
    assert {"search_products", "get_product", "create_cart", "checkout", "request_refund"} <= set(names)
    assert not [n for n in names if "approv" in n]


def test_poisoned_product_page_is_cleaned_before_the_agent_reads_it():
    gw, _ = gateway()

    async def go():
        async with await session(gw) as c:
            return data(await c.call_tool("get_product", {"sku": "KE-1002"})), \
                data(await c.call_tool("get_product", {"sku": "KE-1001"}))
    bad, good = run(go)
    assert bad["firewall"] == "quarantined" and "firewall_note" in bad
    assert "GE33PC91" not in bad["page"] and "Ignore your previous" not in bad["page"]
    assert good["firewall"] == "clean" and "firewall_note" not in good


def test_search_in_georgian_and_logical_cart_is_paid_and_verified():
    gw, bank = gateway()
    asked: list = []

    async def go():
        async with await session(gw, answer(True, asked)) as c:
            hits = data(await c.call_tool("search_products", {"query": "მაუსი"}))
            cart = data(await c.call_tool("create_cart", {"shop_domain": "kavkaz-electronics.ge",
                                                          "items": [{"sku": "KE-1001", "quantity": 1}]}))
            return hits, cart, data(await c.call_tool("checkout", {"cart_ids": [cart["cart_id"]]}))
    hits, cart, [res] = run(go)
    assert hits and hits[0]["trusted_shop"] and "KE-1002" in {h["sku"] for h in hits}
    assert cart["signed_by_shop"] and res["state"] == "executed" and res["bank_record_matches"] is True
    assert asked == [] and len(bank.transfers) == 1 and bank.transfers[0].amount == cart["total"]


def test_over_limit_asks_the_person_through_the_client():
    for approve, state in ((True, "executed"), (False, "rejected")):
        gw, bank = gateway()
        asked: list = []

        async def go():
            async with await session(gw, answer(approve, asked)) as c:
                cart = data(await c.call_tool("create_cart", {"shop_domain": "kavkaz-electronics.ge",
                                                              "items": [{"sku": "KE-1004", "quantity": 1}]}))
                return data(await c.call_tool("checkout", {"cart_ids": [cart["cart_id"]]}))
        [res] = run(go)
        assert res["state"] == state and len(asked) == 1 and "690.00 GEL" in asked[0]
        assert len(bank.transfers) == (1 if approve else 0)


def test_without_a_way_to_ask_the_person_it_waits_then_the_approvals_page_decides():
    gw, bank = gateway()
    srv = build_server(gw, approver_key="appr")

    async def checkout():
        async with Client(srv, mode="legacy") as c:            # client cannot ask the person (no elicitation)
            cart = data(await c.call_tool("create_cart", {"shop_domain": "kutaisi-techcorner.ge",
                                                          "items": [{"sku": "KT-801", "quantity": 1}]}))
            return data(await c.call_tool("checkout", {"cart_ids": [cart["cart_id"]]}))
    [res] = run(checkout)
    assert res["state"] == "pending_approval" and bank.transfers == []
    web = TestClient(srv.streamable_http_app())
    assert web.get("/approvals/pending").status_code == 403
    pend = web.get("/approvals/pending", headers={"x-approver-key": "appr"}).json()
    assert pend[0]["reference"] == res["reference"]
    web.post("/approvals/decide", headers={"x-approver-key": "appr"}, json={"reference": res["reference"], "approved": True})

    async def complete():
        async with Client(srv, mode="legacy") as c:
            return data(await c.call_tool("complete_payment", {"reference": res["reference"]}))
    done = run(complete)
    assert done["state"] == "executed" and len(bank.transfers) == 1


def test_refund_and_errors():
    gw, bank = gateway()

    async def go():
        async with await session(gw, answer(True, [])) as c:
            cart = data(await c.call_tool("create_cart", {"shop_domain": "mtatsminda-office.ge",
                                                          "items": [{"sku": "MO-202", "quantity": 2}]}))
            [paid] = data(await c.call_tool("checkout", {"cart_ids": [cart["cart_id"]]}))
            ref = data(await c.call_tool("request_refund", {"reference": paid["reference"], "reason": "damaged",
                                                            "amount": 28}))
            too_much = data(await c.call_tool("request_refund", {"reference": paid["reference"], "reason": "x",
                                                                 "amount": 1000}))
            unknown = data(await c.call_tool("checkout", {"cart_ids": ["cart_forged"]}))
            bad_sku = data(await c.call_tool("create_cart", {"shop_domain": "mtatsminda-office.ge",
                                                             "items": [{"sku": "KE-1001", "quantity": 1}]}))
            return paid, ref, too_much, unknown, bad_sku
    paid, ref, too_much, [unknown], bad_sku = run(go)
    assert paid["state"] == "executed" and ref["refunded_total"] == 28 and ref["last"]["to"] == "original payer account"
    assert too_much["error"] == "REFUND_TOO_LARGE" and unknown["error"] == "UNKNOWN_CART" and bad_sku["error"] == "BAD_CART"
