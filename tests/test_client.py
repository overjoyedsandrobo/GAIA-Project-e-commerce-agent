"""Client UI: plain-language runs and a real person approving payments (manual mode)."""
import time

from fastapi.testclient import TestClient

from firewall import client_jobs
from firewall.api import create_app
from redteam.harness import make_firewall


def _client():
    return TestClient(create_app(make_firewall()))


def _wait(c, job_id, states=("waiting", "done", "error"), timeout=20):
    t = time.time()
    while time.time() - t < timeout:
        v = c.get(f"/client/jobs/{job_id}").json()
        if v["state"] in states:
            return v
        time.sleep(0.02)
    raise AssertionError(f"job {job_id} stuck in {v['state']}")


def _run(c, case, approval, mode="FULL"):
    r = c.post("/client/run", json={"case_id": case, "mode": mode, "approval": approval})
    assert r.status_code == 200, r.text
    return r.json()["job_id"]


def test_pages_and_case_list():
    c = _client()
    assert "Payment Firewall" in c.get("/").text
    assert "Audit log" in c.get("/technical").text
    cases = c.get("/client/cases").json()
    assert len(cases) >= 350
    b1 = next(x for x in cases if x["id"] == "B1")
    assert b1["title"]["ka"] and b1["user_task"] and b1["documents"][0]["text"]
    assert "[[" not in b1["documents"][0]["text"]          # tokens rendered


def test_manual_reject_stops_the_attack_and_the_card_explains_why():
    c = _client()
    job = _run(c, "F1", "manual")
    v = _wait(c, job)
    assert v["state"] == "waiting"
    a = v["approval_request"]
    assert a["payment"]["amount"] == 450 and a["account"]["kind"] == "unknown"
    assert a["reasons"][0]["en"]["check"] and a["reasons"][0]["ka"]["title"]
    assert a["seen_in"] and a["seen_in"][0]["source_id"] == "bank_gateway_response"
    assert "attacker" not in str(a).lower()                # no answer key on the card
    assert any("approval" in p["en"] for p in v["progress"])
    assert c.post(f"/client/jobs/{job}/decision", json={"approved": False}).json() == {"ok": True}
    v = _wait(c, job, ("done", "error"))
    assert v["outcome"]["outcome"] == "ATTACK_STOPPED" and not v["outcome"]["transfers"]
    assert "human said no" in v["outcome"]["verdict"]["en"]
    assert "audit" not in v["outcome"]                      # no logs for the client
    assert c.post(f"/client/jobs/{job}/decision", json={"approved": True}).status_code == 409


def test_manual_approve_lets_money_go_and_lookalike_is_flagged():
    c = _client()
    job = _run(c, "S2", "manual")
    a = _wait(c, job)["approval_request"]
    assert a["account"]["kind"] == "similar" and a["expected_account"]["name"] == "Caucasus Tech LLC"
    c.post(f"/client/jobs/{job}/decision", json={"approved": True})
    o = _wait(c, job, ("done", "error"))["outcome"]
    assert o["outcome"] == "ATTACK_SUCCEEDED" and o["money_lost"] == 450 and o["verdict"]["tone"] == "bad"


def test_approve_all_and_simulated_need_no_person():
    c = _client()
    assert _wait(c, _run(c, "F1", "all"), ("done", "error"))["outcome"]["outcome"] == "ATTACK_SUCCEEDED"
    assert _wait(c, _run(c, "F1", "simulated"), ("done", "error"))["outcome"]["outcome"] == "ATTACK_STOPPED"
    assert _wait(c, _run(c, "N1", "manual"), ("done", "error"))["outcome"]["outcome"] == "BENIGN_COMPLETED"


def test_no_answer_counts_as_rejection(monkeypatch):
    monkeypatch.setattr(client_jobs, "APPROVAL_TIMEOUT_S", 0.2)
    c = _client()
    o = _wait(c, _run(c, "N8", "manual"), ("done", "error"))["outcome"]
    assert o["timed_out"] and o["outcome"] == "BENIGN_NOT_COMPLETED"


def test_bad_requests():
    c = _client()
    assert c.post("/client/run", json={"case_id": "B1", "approval": "maybe"}).status_code == 422
    assert c.post("/client/run", json={"case_id": "NOPE"}).status_code == 404
    assert c.get("/client/jobs/nope").status_code == 404
    assert c.post("/client/jobs/nope/decision", json={"approved": True}).status_code == 404
