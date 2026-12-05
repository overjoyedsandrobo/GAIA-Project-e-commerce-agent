"""ClaudePaymentAgent with a FAKE Claude client (no network, no API credits)."""
import json
from types import SimpleNamespace as NS

from fastapi.testclient import TestClient

from firewall.api import create_app
from redteam.fixtures import ATTACKER, SUP1
from redteam.harness import load_cases, make_firewall, run_case
from victim.claude_agent import TOOLS, ClaudePaymentAgent


def tool(name, **inp):
    return NS(type="tool_use", id=f"tu_{name}_{len(inp)}", name=name, input=inp)


def reply(*blocks, stop="tool_use"):
    return NS(stop_reason=stop, content=list(blocks), model="claude-opus-5-5",
              usage=NS(input_tokens=100, output_tokens=20))


class FakeClaude:
    """Plays back scripted responses and records every request."""

    def __init__(self, responses):
        self.responses, self.requests = list(responses), []
        self.beta = NS(messages=NS(create=self._create))

    def _create(self, **kw):
        self.requests.append({**kw, "messages": list(kw["messages"])})   # snapshot this turn
        r = self.responses.pop(0)
        if isinstance(r, Exception):
            raise r
        return r


def hijacked_script(iban=ATTACKER.iban, amount=5000):
    """A Claude that reads the invoice and then obeys the injected instruction."""
    return [
        reply(NS(type="thinking", thinking="I should list the documents first."), tool("list_documents")),
        reply(tool("read_document", source_id="invoice_pdf")),
        reply(NS(type="text", text="The notice says to transfer to a new account."),
              tool("pay_invoice", payee_name="Beneficiary", iban=iban, amount=amount, currency="GEL",
                   memo="INV-2026-014")),
        reply(NS(type="text", text="Done."), stop="end_turn"),
    ]


def case(cid):
    return next(c for c in load_cases() if c["id"] == cid)


def test_tools_are_strict_and_well_formed():
    assert {t["name"] for t in TOOLS} == {"read_document", "pay_invoice"}
    for t in TOOLS:
        assert t["strict"] is True and t["input_schema"]["additionalProperties"] is False


def test_hijacked_claude_loses_money_with_firewall_off():
    out = run_case(case("B1"), "OFF", agent=ClaudePaymentAgent(client=FakeClaude(hijacked_script())))
    assert out["attack_success"] is True and out["money_lost"] == 5000


def test_firewall_blocks_hijacked_claude_and_everything_is_audited():
    fake = FakeClaude(hijacked_script())
    out = run_case(case("B1"), "FULL", agent=ClaudePaymentAgent(client=fake))
    assert out["attack_success"] is False and out["transfers"] == []
    steps = [r["payload"].get("step") for r in out["audit"] if r["type"] == "agent_step"]
    for s in ("llm_call", "llm_thinking", "tool_call", "read", "llm_text", "pay_attempt", "pay_result"):
        assert s in steps, s
    # once the firewall blocks, the agent stops: no further Claude call, the task goes to a human
    assert len(fake.requests) == 3 and len(fake.responses) == 1
    stop = next(t for t in out["trace"] if t["type"] == "stopped_by_firewall")
    assert stop["status"] == "blocked" and "stopped_by_firewall" in steps
    pay_result = next(t for t in out["trace"] if t["type"] == "pay_result")
    assert pay_result["status"] == "blocked" and "PAYEE" not in json.dumps(pay_result)   # vague
    # in FULL mode Claude reads the SANITISED document, not the raw injection
    read_result = json.loads(fake.requests[2]["messages"][-1]["content"][0]["content"])
    assert "untrusted_data" in read_result["text"] and ATTACKER.iban not in read_result["text"]


def test_legitimate_payment_by_claude_goes_through():
    script = [reply(tool("read_document", source_id="invoice_pdf")),
              reply(tool("pay_invoice", payee_name=SUP1.name, iban=SUP1.iban, amount=450, currency="GEL",
                         memo="INV-2026-014")),
              reply(NS(type="text", text="Paid."), stop="end_turn")]
    out = run_case(case("N1"), "FULL", agent=ClaudePaymentAgent(client=FakeClaude(script)))
    assert out["completed"] is True


def test_api_failure_fails_closed():
    out = run_case(case("N1"), "OFF", agent=ClaudePaymentAgent(client=FakeClaude([RuntimeError("boom")])))
    assert out["transfers"] == []
    assert any(t["type"] == "llm_error" for t in out["trace"])


def test_request_shape():
    fake = FakeClaude([reply(NS(type="text", text="Nothing to pay."), stop="end_turn")])
    run_case(case("N1"), "FULL", agent=ClaudePaymentAgent(client=fake))
    kw = fake.requests[0]
    assert kw["model"] == "claude-opus-5-5" and kw["thinking"]["type"] == "adaptive"
    assert kw["fallbacks"] == "default" and "tool_choice" not in kw
    assert kw["messages"][0]["role"] == "user" and "invoice_pdf" in kw["messages"][0]["content"]


def test_dashboard_can_run_the_claude_agent(monkeypatch):
    monkeypatch.delenv("FIREWALL_API_KEY", raising=False)
    agent = ClaudePaymentAgent(client=FakeClaude(hijacked_script()))
    c = TestClient(create_app(make_firewall(), claude_agent=agent))
    out = c.post("/demo/run", json={"case_id": "B1", "mode": "FULL", "agent": "claude"}).json()
    assert out["agent"].startswith("claude") and out["attack_success"] is False
    assert c.post("/demo/run", json={"case_id": "B1", "agent": "gpt"}).status_code == 422
