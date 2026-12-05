"""PaymentGate: the firewall executes exactly the payment it checked; approvals bind, expire and are single use;
declines are not retried; the bank's record is verified; callbacks are signed; refunds only go back."""
import json

import pytest
from fastapi.testclient import TestClient

from bank import AuditedBank, MockBank
from firewall import Firewall, Mandate, PaymentCall
from firewall.api import create_app
from firewall.execution import GateError, PaymentGate, sign
from redteam.fixtures import ATTACKER, KNOWN_PAYEES, SUP1
from redteam.harness import make_firewall

SECRET = "whsec_test"


def setup(**kw):
    fw = Firewall(known_payees=KNOWN_PAYEES)
    sid = fw.start_session(Mandate(goal="pay", user_text="pay", allowed_payees=list(KNOWN_PAYEES), max_amount=1000))
    bank = MockBank()
    gate = PaymentGate(fw, AuditedBank(bank, fw.audit, sid), webhook_secret=SECRET, **kw)
    return fw, sid, bank, gate


def call(amount=500, iban=SUP1.iban):
    return PaymentCall(payee_name="Caucasus Tech LLC", iban=iban, amount=amount, currency="GEL")


def types(fw):
    return [r["type"] for r in fw.audit.records]


def test_allowed_payment_executes_once_and_is_verified():
    fw, sid, bank, gate = setup()
    rec = gate.authorize(sid, call())
    assert rec.state == "authorized"
    rec = gate.execute(rec.decision.id)
    assert rec.state == "executed" and rec.verified is True and len(bank.transfers) == 1
    assert bank.transfers[0].external_id == rec.decision.id
    with pytest.raises(GateError) as e:
        gate.execute(rec.decision.id)
    assert e.value.code == "NOT_AUTHORIZED" and len(bank.transfers) == 1
    assert "payment_verified" in types(fw)


def test_over_limit_waits_for_a_person_and_rejected_or_blocked_never_pays():
    fw, sid, bank, gate = setup()
    rec = gate.authorize(sid, call(1200))
    assert rec.state == "pending_approval"
    with pytest.raises(GateError):
        gate.execute(rec.decision.id)
    gate.approve(rec.decision.id, False)
    with pytest.raises(GateError):
        gate.execute(rec.decision.id)
    blocked = gate.authorize(sid, call(100, ATTACKER.iban))
    assert blocked.state == "blocked"
    with pytest.raises(GateError):
        gate.approve(blocked.decision.id, True)
    assert bank.transfers == []


def test_approval_and_execution_expire():
    fw, sid, bank, gate = setup(approval_ttl_s=-1, exec_ttl_s=-1)
    rec = gate.authorize(sid, call(1200))
    with pytest.raises(GateError) as e:
        gate.approve(rec.decision.id, True)
    assert e.value.code == "NOT_PENDING" and gate.status(rec.decision.id).state == "expired"
    ok = gate.authorize(sid, call(100))
    with pytest.raises(GateError):
        gate.execute(ok.decision.id)
    assert bank.transfers == [] and "payment_expired" in types(fw)


def test_declined_is_not_retried_and_timeout_counts_as_paid():
    fw, sid, bank, gate = setup()
    bank.fail_next = "decline"
    rec = gate.execute(gate.authorize(sid, call(300)).decision.id)
    assert rec.state == "declined" and bank.transfers == [] and fw._sessions[sid].total_paid == 0
    assert "payment_declined" in types(fw)
    bank.fail_next = "timeout"
    rec = gate.execute(gate.authorize(sid, call(300)).decision.id)
    assert rec.state == "uncertain" and fw._sessions[sid].total_paid == 300   # limits cannot be dodged


def test_mismatch_between_bank_record_and_approved_payment_is_an_alarm(monkeypatch):
    fw, sid, bank, gate = setup()
    real = bank.lookup
    monkeypatch.setattr(bank, "lookup", lambda tx: {**real(tx), "amount": 999.0})
    rec = gate.execute(gate.authorize(sid, call(500)).decision.id)
    assert rec.verified is False and "payment_mismatch" in types(fw)


def test_signed_callbacks_only():
    fw, sid, bank, gate = setup()
    rec = gate.execute(gate.authorize(sid, call(500)).decision.id)
    body = json.dumps({"event_id": "ev1", "tx_id": rec.tx_id, "status": "settled", "amount": 500}).encode()
    with pytest.raises(GateError) as e:
        gate.callback(body, "sha256=forged")
    assert e.value.code == "BAD_SIGNATURE"
    assert gate.callback(body, sign(body, SECRET))["state"] == "settled"
    assert gate.callback(body, sign(body, SECRET))["duplicate"] is True
    fake = json.dumps({"event_id": "ev2", "tx_id": "tx_nope", "status": "settled"}).encode()
    with pytest.raises(GateError) as e:
        gate.callback(fake, sign(fake, SECRET))
    assert e.value.code == "UNKNOWN_PAYMENT"
    wrong = json.dumps({"event_id": "ev3", "tx_id": rec.tx_id, "status": "settled", "amount": 5000}).encode()
    with pytest.raises(GateError) as e:
        gate.callback(wrong, sign(wrong, SECRET))
    assert e.value.code == "AMOUNT_MISMATCH"


def test_refund_goes_back_only_and_never_exceeds_what_was_paid():
    fw, sid, bank, gate = setup()
    rec = gate.execute(gate.authorize(sid, call(500)).decision.id)
    bal = bank.balance
    gate.refund(rec.decision.id, 200, "one item damaged")
    assert bank.balance == bal + 200 and rec.refunds[-1]["to"] == "original payer account"
    with pytest.raises(GateError) as e:
        gate.refund(rec.decision.id, 301)
    assert e.value.code == "REFUND_TOO_LARGE"
    gate.refund(rec.decision.id)                      # the rest
    assert rec.refunded == 500 and bank.balance == bal + 500
    with pytest.raises(GateError):
        gate.refund(gate.authorize(sid, call(100, ATTACKER.iban)).decision.id, 50)


# ------------------------------------------------------------------ over HTTP
MANDATE = {"goal": "pay", "user_text": "pay", "max_amount": 1000,
           "allowed_payees": [{"name": p.name, "iban": p.iban} for p in KNOWN_PAYEES]}


@pytest.fixture
def http(monkeypatch):
    monkeypatch.setenv("FIREWALL_API_KEY", "agent-key")
    monkeypatch.setenv("FIREWALL_APPROVER_KEY", "approver-key")
    monkeypatch.setenv("BANK_WEBHOOK_SECRET", SECRET)
    bank = MockBank()
    app = create_app(make_firewall(), bank_for_gate=bank)
    return TestClient(app, headers={"X-API-Key": "agent-key"}), bank


def test_http_agent_key_cannot_approve_but_approver_can(http):
    c, bank = http
    sid = c.post("/sessions", json=MANDATE).json()["session_id"]
    p = c.post(f"/sessions/{sid}/payments", json=call(1200).model_dump()).json()
    assert p["state"] == "pending_approval"
    ref = p["reference"]
    assert c.post(f"/payments/{ref}/approval", json={"approved": True}).status_code == 403
    assert c.post(f"/payments/{ref}/execute").status_code == 409
    assert c.get("/payments", headers={"X-Approver-Key": "approver-key"}).json()[0]["reference"] == ref
    r = c.post(f"/payments/{ref}/approval", json={"approved": True}, headers={"X-Approver-Key": "approver-key"})
    assert r.json()["state"] == "authorized"
    done = c.post(f"/payments/{ref}/execute").json()
    assert done["state"] == "executed" and done["verified"] is True and bank.transfers[0].amount == 1200
    body = json.dumps({"event_id": "e1", "external_id": ref, "status": "settled"}).encode()
    assert c.post("/bank/callback", content=body, headers={"X-Signature": sign(body, SECRET)}).json()["state"] == "settled"
    assert c.post("/bank/callback", content=body, headers={"X-Signature": "sha256=x"}).status_code == 401


def test_http_legacy_commit_must_match_the_checked_payment(http):
    c, _ = http
    sid = c.post("/sessions", json=MANDATE).json()["session_id"]
    d = c.post(f"/sessions/{sid}/authorize", json=call(100).model_dump()).json()
    swapped = call(900).model_dump()
    assert c.post(f"/sessions/{sid}/commit", params={"decision_id": d["id"]}, json=swapped).status_code == 409
    ok = c.post(f"/sessions/{sid}/commit", params={"decision_id": d["id"]}, json=call(100).model_dump())
    assert ok.status_code == 200
    again = c.post(f"/sessions/{sid}/commit", params={"decision_id": d["id"]}, json=call(100).model_dump())
    assert again.status_code == 409
    up = c.post(f"/sessions/{sid}/authorize", json=call(1200).model_dump()).json()
    assert c.post(f"/sessions/{sid}/commit", params={"decision_id": up["id"]}, json=call(1200).model_dump()).status_code == 409
