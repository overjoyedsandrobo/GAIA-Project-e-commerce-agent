"""Solana Devnet adapter, offline: validation, signing, memo anchors, safety rails. No network."""
import asyncio
import json
import re
from decimal import Decimal
from types import SimpleNamespace

import pytest
from solders.hash import Hash
from solders.keypair import Keypair

from bank.solana_devnet import (SolanaAdapter, SolanaBank, anchor_text, create_keypair, is_address, load_keypair,
                                parse_amount)


def _adapter(client=None):
    ad = SolanaAdapter(keypair_path="unused", rpc_url="https://api.devnet.solana.com", client=client)
    ad._kp = Keypair()
    return ad


def test_addresses_are_validated_not_just_pattern_matched():
    assert is_address(str(Keypair().pubkey()))
    for bad in ["", "hello", "GE97ZT1100000000000001", "0OIl" * 10, "1" * 50]:
        assert not is_address(bad), bad


def test_amounts_and_hard_cap():
    assert parse_amount("0.01", Decimal(1)) == 10_000_000
    for bad in ["0", "-1", "abc", "nan", "2", "0.0000000001"]:
        with pytest.raises(ValueError):
            parse_amount(bad, Decimal(1))


def test_mainnet_is_refused():
    with pytest.raises(ValueError):
        SolanaAdapter(rpc_url="https://api.mainnet-beta.solana.com")


def test_transfer_is_signed_and_cannot_pay_itself():
    ad = _adapter()
    ix, lamports = ad.transfer_instructions(str(Keypair().pubkey()), "0.01", memo="INV-1")
    assert lamports == 10_000_000 and len(ix) == 2
    assert all(ad.build(ix, Hash.default()).verify_with_results())
    with pytest.raises(ValueError):
        ad.transfer_instructions(ad.address, "0.01")


def test_anchor_memo_is_short_and_has_no_document_text():
    rec = {"verdict": "BLOCK", "codes": ["PAYEE_IBAN_MISMATCH"], "decision_id": "d_1",
           "document": "secret invoice text " * 50}
    text = anchor_text(rec)
    assert text.startswith("fw:v1:BLOCK:PAYEE_IBAN_MISMATCH:d_1:") and "secret" not in text
    assert len(text.encode()) < 200


def test_pay_sends_one_signed_transaction():
    sent = []

    class FakeClient:
        async def get_latest_blockhash(self):
            return SimpleNamespace(value=SimpleNamespace(blockhash=Hash.default()))

        async def send_transaction(self, tx):
            sent.append(tx)
            return SimpleNamespace(value=tx.signatures[0])

        async def confirm_transaction(self, sig):
            return None

    ad = _adapter(FakeClient())
    out = asyncio.run(ad.pay(str(Keypair().pubkey()), "0.01"))
    assert len(sent) == 1 and out["signature"] == str(sent[0].signatures[0])
    assert "cluster=devnet" in out["explorer"]


def test_keypair_file_roundtrip_and_no_overwrite(tmp_path):
    p = tmp_path / "w.json"
    kp = create_keypair(p)
    assert load_keypair(p).pubkey() == kp.pubkey()
    with pytest.raises(FileExistsError):
        create_keypair(p)


# ------------------------------------------------------------------ SolanaBank (PAYMENT_BANK=solana), offline
SYSTEM = "11111111111111111111111111111111"
MEMO = "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr"


class FakeChain:
    """A Devnet stand-in: keeps what was sent and serves it back as jsonParsed, decoded from the signed bytes."""

    def __init__(self, send_error=None, confirm_error=None, onchain_err=None):
        self.sent, self.send_error, self.confirm_error, self.onchain_err = [], send_error, confirm_error, onchain_err
        self.override = None     # replace what get_transaction returns (tampering tests)

    async def get_latest_blockhash(self):
        return SimpleNamespace(value=SimpleNamespace(blockhash=Hash.default(), last_valid_block_height=100))

    async def send_transaction(self, tx):
        if self.send_error:
            raise self.send_error
        self.sent.append(tx)
        return SimpleNamespace(value=tx.signatures[0])

    async def confirm_transaction(self, sig, commitment=None, last_valid_block_height=None):
        if self.confirm_error:
            raise self.confirm_error
        return SimpleNamespace(value=[SimpleNamespace(err=self.onchain_err)])

    async def get_balance(self, pubkey):
        return SimpleNamespace(value=987_654_321)

    async def get_transaction(self, sig, encoding="json", commitment=None, max_supported_transaction_version=None):
        from solders.rpc.responses import GetTransactionResp
        tx = next((t for t in self.sent if t.signatures[0] == sig), None)
        if tx is None:
            return SimpleNamespace(value=None)
        msg, keys = tx.message, [str(k) for k in tx.message.account_keys]
        instrs = []
        for ix in msg.instructions:
            prog, data = keys[ix.program_id_index], bytes(ix.data)
            if prog == SYSTEM:
                assert int.from_bytes(data[:4], "little") == 2              # system "transfer"
                instrs.append({"program": "system", "programId": SYSTEM, "stackHeight": None, "parsed": {
                    "type": "transfer", "info": {"source": keys[ix.accounts[0]], "destination": keys[ix.accounts[1]],
                                                 "lamports": int.from_bytes(data[4:12], "little")}}})
            elif prog == MEMO:
                instrs.append({"program": "spl-memo", "programId": MEMO, "stackHeight": None,
                               "parsed": data.decode()})
        result = {"slot": 7, "blockTime": 1, "version": 0,
                  "meta": {"err": None, "fee": 5000, "preBalances": [], "postBalances": [], "innerInstructions": [],
                           "logMessages": [], "preTokenBalances": [], "postTokenBalances": [], "rewards": [],
                           "status": {"Ok": None}, "loadedAddresses": {"writable": [], "readonly": []}},
                  "transaction": {"signatures": [str(sig)], "message": {
                      "accountKeys": [{"pubkey": k, "signer": i == 0, "writable": i < 2, "source": "transaction"}
                                      for i, k in enumerate(keys)],
                      "recentBlockhash": SYSTEM, "addressTableLookups": [], "instructions": instrs}}}
        if self.override:
            self.override(result)
        return GetTransactionResp.from_json(json.dumps({"jsonrpc": "2.0", "id": 1, "result": result}))


def _bank(chain=None, payees=None):
    from redteam.fixtures import SUP1
    wallet = str(Keypair().pubkey())
    bank = SolanaBank(adapter=_adapter(chain or FakeChain()),
                      payees=payees if payees is not None else {SUP1.iban: wallet})
    return bank, wallet


def _call(amount=500, currency="GEL", iban=None):
    from firewall import PaymentCall
    from redteam.fixtures import SUP1
    return PaymentCall(payee_name="Caucasus Tech LLC", iban=iban or SUP1.iban, amount=amount, currency=currency)


def test_bank_pays_the_listed_wallet_converted_with_the_decision_id_in_the_memo():
    from redteam.fixtures import SUP1
    chain = FakeChain()
    bank, wallet = _bank(chain)
    res = bank.pay(_call(1200), external_id="d_abc123")
    assert res.ok and res.status == "CONFIRMED" and res.tx_id == str(chain.sent[0].signatures[0])
    found = bank.lookup(res.tx_id)
    assert found["to"] == wallet and found["lamports"] == 12_000_000            # 1,200 GEL * 0.00001 = 0.012 SOL
    assert found["iban"] == SUP1.iban and found["amount"] == pytest.approx(1200) and found["currency"] == "GEL"
    assert found["external_id"] == "d_abc123" and found["status"] == "CONFIRMED"
    assert "cluster=devnet" in found["explorer"]


@pytest.mark.parametrize("why,kw,payees", [
    ("unlisted IBAN", {"iban": "GE00AT0000000000000666"}, None),
    ("no rate for the currency", {"currency": "USD"}, None),
    ("over the hard cap", {"amount": 200_000}, None),          # 2 SOL > 1 SOL cap
    ("empty payee list", {}, {}),
])
def test_bank_refuses_before_sending(why, kw, payees):
    chain = FakeChain()
    bank, _ = _bank(chain, payees)
    res = bank.pay(_call(**kw), external_id="d_1")
    assert not res.ok and res.sent is False and "refused before sending" in res.error, why
    assert chain.sent == []


def test_bank_payee_list_is_validated(tmp_path):
    from bank.solana_devnet import load_payees
    w = str(Keypair().pubkey())
    p = tmp_path / "payees.json"
    p.write_text(json.dumps({"_note": "comment keys are skipped", "ge29 nb00 0000 0101 9049 17": w}))
    assert load_payees(p) == {"GE29NB0000000101904917": w}
    p.write_text(json.dumps({"GE29NB0000000101904917": "not-an-address"}))
    with pytest.raises(ValueError):
        load_payees(p)
    p.write_text(json.dumps({"GE29NB0000000101904917": w, "GE00AT0000000000000666": w}))
    with pytest.raises(ValueError):
        load_payees(p)


def test_bank_outcomes_rejected_unknown_expired_failed():
    from solana.rpc.core import RPCException, TransactionExpiredBlockheightExceededError
    r = _bank(FakeChain(send_error=RPCException("insufficient funds")))[0].pay(_call(), "d_1")
    assert not r.ok and r.sent and not r.uncertain and r.status == "REJECTED"
    r = _bank(FakeChain(send_error=TimeoutError("read timeout")))[0].pay(_call(), "d_1")
    assert not r.ok and r.uncertain and r.tx_id                   # may have landed: counted, status checkable
    r = _bank(FakeChain(confirm_error=TimeoutError("slow")))[0].pay(_call(), "d_1")
    assert not r.ok and r.uncertain and r.tx_id
    r = _bank(FakeChain(confirm_error=TransactionExpiredBlockheightExceededError("x")))[0].pay(_call(), "d_1")
    assert not r.ok and not r.uncertain and r.status == "EXPIRED"
    r = _bank(FakeChain(onchain_err="InsufficientFundsForRent"))[0].pay(_call(), "d_1")
    assert not r.ok and not r.uncertain and r.status == "FAILED"


def test_lookup_flags_what_the_chain_does_not_match():
    chain = FakeChain()
    bank, _ = _bank(chain)
    tx = bank.pay(_call(), external_id="d_1").tx_id
    other = str(Keypair().pubkey())

    def redirect(result):
        result["transaction"]["message"]["instructions"][0]["parsed"]["info"]["destination"] = other
    chain.override = redirect
    assert bank.lookup(tx)["iban"] == f"unlisted wallet {other}"

    def foreign_payer(result):
        result["transaction"]["message"]["instructions"][0]["parsed"]["info"]["source"] = other
    chain.override = foreign_payer
    assert bank.lookup(tx)["external_id"] == "?" and "not paid from" in bank.lookup(tx)["status"]

    def no_memo(result):
        del result["transaction"]["message"]["instructions"][1]
    chain.override = no_memo
    assert bank.lookup(tx)["external_id"] == "?"

    chain.override = None
    assert bank.lookup(str(Keypair().sign_message(b"x"))) is None       # not on chain


def test_gate_end_to_end_on_solana_executes_verifies_and_blocks():
    from bank import AuditedBank
    from firewall import Firewall, Mandate
    from firewall.execution import PaymentGate
    from redteam.fixtures import ATTACKER, KNOWN_PAYEES
    fw = Firewall(known_payees=KNOWN_PAYEES)
    sid = fw.start_session(Mandate(goal="pay", user_text="pay", allowed_payees=list(KNOWN_PAYEES), max_amount=1000))
    chain = FakeChain()
    bank, _ = _bank(chain)
    gate = PaymentGate(fw, AuditedBank(bank, fw.audit, sid), webhook_secret="s")
    rec = gate.execute(gate.authorize(sid, _call(500)).decision.id)
    assert rec.state == "executed" and rec.verified is True and len(chain.sent) == 1
    checked = [r["payload"] for r in fw.audit.records if r["type"] == "bank_status_checked"][-1]
    assert checked["bank"] == "solana_devnet" and checked["verified"] is True and checked["external_id_matches"]
    blocked = gate.authorize(sid, _call(100, iban=ATTACKER.iban))
    assert blocked.state == "blocked" and len(chain.sent) == 1                 # the firewall stops it first


def test_payment_bank_env_selects_solana(monkeypatch):
    from firewall.api import _default_gate_bank
    from redteam.harness import make_firewall
    monkeypatch.setenv("PAYMENT_BANK", "solana")
    assert _default_gate_bank(make_firewall(None)).name == "solana_devnet"


# ------------------------------------------------------------------ VerdictAnchor (SOLANA_ANCHOR=on), offline
def _anchored_firewall(chain):
    from bank.solana_devnet import attach_anchor
    from firewall import Firewall, Mandate
    from redteam.fixtures import KNOWN_PAYEES
    fw = Firewall(known_payees=KNOWN_PAYEES)
    anchor = attach_anchor(fw.audit, adapter=_adapter(chain), force=True)
    sid = fw.start_session(Mandate(goal="pay", user_text="pay", allowed_payees=list(KNOWN_PAYEES), max_amount=1000))
    return fw, sid, anchor


def _of(fw, type_):
    return [r["payload"] for r in fw.audit.records if r["type"] == type_]


def test_every_decision_is_anchored_with_the_audit_hash_and_no_private_data():
    from redteam.fixtures import ATTACKER
    chain = FakeChain()
    fw, sid, anchor = _anchored_firewall(chain)
    ok = fw.authorize(sid, _call(500))
    bad = fw.authorize(sid, _call(100, iban=ATTACKER.iban))
    fw.record_approval(ok.id, True, by="cfo", session_id=sid)
    assert anchor.flush(10)
    done = {p["decision_id"]: p for p in _of(fw, "verdict_anchored")}
    assert len(done) == 2 and len(_of(fw, "verdict_anchored")) == 3 and len(chain.sent) == 3
    memos = [bytes(t.message.instructions[0].data).decode() for t in chain.sent]
    assert any(m.startswith(f"fw:v1:BLOCK:PAYEE_IBAN_MISMATCH:{bad.id}:") for m in memos)
    assert any(m.startswith(f"fw:v1:ALLOW::{ok.id}:") for m in memos)
    assert any(m.startswith(f"fw:v1:APPROVED:by:cfo:{ok.id}:") for m in memos)
    for p in _of(fw, "verdict_anchored"):               # the memo commits to the hash-chained audit log
        rec = fw.audit.records[p["audit_seq"]]
        assert p["memo"].endswith(rec["hash"]) and p["audit_hash"] == rec["hash"]
        assert "cluster=devnet" in p["explorer"]
    shape = re.compile(r"^fw:v1:(ALLOW|BLOCK|APPROVED):([A-Z_,]*|by:cfo):(d_[0-9a-f]{8}):([0-9a-f]{64})$")
    for m in memos:                                     # only: verdict, codes, decision id, audit hash
        assert (g := shape.match(m)) and g.group(3) in (ok.id, bad.id), m
    assert fw.audit.verify() == (True, None)


def test_anchor_failure_is_logged_and_never_changes_the_decision():
    chain = FakeChain(send_error=TimeoutError("devnet down"))
    fw, sid, anchor = _anchored_firewall(chain)
    d = fw.authorize(sid, _call(500))
    assert d.verdict.value == "ALLOW"
    assert anchor.flush(10)
    failed = _of(fw, "anchor_failed")
    assert len(failed) == 1 and failed[0]["decision_id"] == d.id and "devnet down" in failed[0]["error"]
    assert _of(fw, "verdict_anchored") == []


def test_anchor_is_off_by_default_and_a_broken_listener_never_breaks_the_log(monkeypatch):
    from bank.solana_devnet import attach_anchor
    from firewall.audit import AuditLog
    monkeypatch.delenv("SOLANA_ANCHOR", raising=False)
    log = AuditLog()
    assert attach_anchor(log) is None and log.listeners == []

    def boom(rec):
        raise RuntimeError("listener bug")
    log.listeners.append(boom)
    log.append("payment_decision", {"decision_id": "d_1"})
    assert len(log.records) == 1 and log.verify() == (True, None)


# ------------------------------------------------------------------ dashboards with bank=solana, offline
def _solana_app(chain):
    from fastapi.testclient import TestClient

    from firewall.api import create_app
    from redteam.fixtures import KNOWN_PAYEES
    from redteam.harness import make_firewall
    bank = SolanaBank(adapter=_adapter(chain), payees={p.iban: str(Keypair().pubkey()) for p in KNOWN_PAYEES})
    return TestClient(create_app(make_firewall(), solana=bank)), bank


def test_bank_info_shows_only_the_public_address_and_the_balance(monkeypatch):
    monkeypatch.delenv("FIREWALL_API_KEY", raising=False)
    c, bank = _solana_app(FakeChain())
    info = c.get("/bank/info").json()
    assert info["solana_configured"] is True and info["solana_address"] == bank.adapter.address
    assert info["solana_payees"] == 6 and "cluster=devnet" in info["solana_explorer"]
    assert info["solana_anchor"] is False
    assert c.get("/bank/solana/balance").json()["balance_sol"] == pytest.approx(0.987654321)
    secret = json.dumps(list(bytes(bank.adapter.keypair)))[1:40]
    assert secret not in c.get("/bank/info").text


def test_technical_run_on_solana_pays_verifies_and_blocks_the_attacker(monkeypatch):
    from redteam.fixtures import ATTACKER
    monkeypatch.delenv("FIREWALL_API_KEY", raising=False)
    chain = FakeChain()
    c, bank = _solana_app(chain)
    ok = c.post("/demo/run", json={"case_id": "N1", "mode": "FULL", "bank": "solana"}).json()
    assert ok["completed"] and ok["bank"] == "solana_devnet"
    sigs = {str(t.signatures[0]) for t in chain.sent}
    assert ok["transfers"] and all(t["tx_id"] in sigs for t in ok["transfers"])
    checked = [r["payload"] for r in ok["audit"] if r["type"] == "bank_status_checked"]
    assert checked and all(p["verified"] and "cluster=devnet" in p["explorer"] for p in checked)

    n = len(chain.sent)
    att = c.post("/demo/run", json={"case_id": "B1", "mode": "FULL", "bank": "solana"}).json()
    assert att["attack_success"] is False and ATTACKER.iban not in bank.payees()
    trusted = set(bank.payees().values())
    for tx in chain.sent[n:]:                     # anything sent during the attack run went to a trusted wallet
        assert bank.lookup(str(tx.signatures[0]))["to"] in trusted


def test_client_run_on_solana_links_each_transfer_to_the_explorer(monkeypatch):
    import time
    monkeypatch.delenv("FIREWALL_API_KEY", raising=False)
    c, _ = _solana_app(FakeChain())
    job = c.post("/client/run", json={"case_id": "N1", "mode": "FULL", "approval": "simulated",
                                      "bank": "solana"}).json()["job_id"]
    t = time.time()
    while (v := c.get(f"/client/jobs/{job}").json())["state"] not in ("done", "error") and time.time() - t < 20:
        time.sleep(0.02)
    assert v["state"] == "done", v
    tx = v["outcome"]["transfers"]
    assert tx and all(x["explorer"] == f"https://explorer.solana.com/tx/{x['tx_id']}?cluster=devnet" for x in tx)
    assert v["outcome"]["bank"] == "solana_devnet"


def test_solana_not_configured_is_refused(monkeypatch):
    from fastapi.testclient import TestClient

    from firewall.api import create_app
    from redteam.harness import make_firewall
    monkeypatch.delenv("FIREWALL_API_KEY", raising=False)
    c = TestClient(create_app(make_firewall(), solana=SolanaBank(adapter=_adapter(FakeChain()), payees={})))
    assert c.get("/bank/info").json()["solana_configured"] is False
    assert c.post("/demo/run", json={"case_id": "N1", "bank": "solana"}).status_code == 400
    assert c.get("/bank/solana/balance").status_code == 400
    assert c.post("/demo/run", json={"case_id": "N1", "bank": "paypal"}).status_code == 422
