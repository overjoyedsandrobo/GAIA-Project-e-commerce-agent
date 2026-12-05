import base64
import json

import httpx
import pytest

from bank import TbcBank
from firewall import Firewall, FirewallConfig, GuardedPaymentTool, Mandate, Payee, PaymentCall, Verdict

DEBIT = "GE29TB7777777777777777"
OTHER_BANK = "GE90BG0000000589021505"          # valid IBAN, other bank (BG)
WITHIN = "GE44TB0600051509630891"              # valid IBAN, TBC (TB)


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    import os
    for k in list(os.environ):
        if k.startswith("TBC_"):
            monkeypatch.delenv(k)


class Recorder:
    def __init__(self, transfer_responses=None, token_expires=3600):
        self.requests: list[httpx.Request] = []
        self.transfer_responses = list(transfer_responses or [])
        self.token_expires = token_expires

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if request.url.path == "/oauth/token":
            return httpx.Response(200, json={"access_token": f"tok{len(self.tokens())}", "token_type": "Bearer",
                                             "scope": "bab_transfers", "issued_at": 1, "expires_in": self.token_expires})
        if request.url.path == "/bab/v1/transfers/single":
            r = self.transfer_responses.pop(0) if self.transfer_responses else \
                {"status": 207, "json": {"succeeded": [{"position": 1, "id": 184729}], "failed": []}}
            if isinstance(r, Exception):
                raise r
            return httpx.Response(r["status"], json=r["json"])
        if request.url.path.endswith("/status"):
            return httpx.Response(200, json={"status": "Finished", "transferData": {"transferId": "184729"}})
        return httpx.Response(404, json={"code": "ObjectNotFound"})

    def tokens(self): return [r for r in self.requests if r.url.path == "/oauth/token"]
    def transfers(self): return [r for r in self.requests if r.url.path == "/bab/v1/transfers/single"]


def make(rec, **kw):
    client = httpx.Client(transport=httpx.MockTransport(rec))
    return TbcBank(client_id="id", client_secret="sec", debit_account=DEBIT, client=client, **kw)


def pc(iban=OTHER_BANK, amount=100.0, name="Test Beneficiary", memo="Invoice payment", cur="GEL"):
    return PaymentCall(payee_name=name, iban=iban, amount=amount, currency=cur, memo=memo)


def test_token_request_shape_and_caching():
    rec = Recorder(); bank = make(rec)
    assert bank.pay(pc(), external_id="d_1").ok
    tok = rec.tokens()[0]
    assert tok.headers["authorization"] == "Basic " + base64.b64encode(b"id:sec").decode()
    assert tok.content.decode() == "grant_type=client_credentials&scope=bab_transfers"
    assert bank.pay(pc(), external_id="d_2").ok
    assert len(rec.tokens()) == 1                       # cached
    bank._token_exp = 0                                 # expired
    assert bank.pay(pc(), external_id="d_3").ok
    assert len(rec.tokens()) == 2


def test_other_bank_order_shape():
    rec = Recorder(); bank = make(rec, beneficiary_tax_code="12345678901", document_number=10002)
    res = bank.pay(pc(), external_id="d_abc")
    assert res.ok and res.tx_id == "184729"
    req = rec.transfers()[0]
    assert req.headers["authorization"] == "Bearer tok1"
    order = json.loads(req.content)["singleTransferOrders"][0]
    assert order == {
        "transferType": "TransferToOtherBankNationalCurrency", "position": 1,
        "debitAccount": {"accountNumber": DEBIT, "accountCurrencyCode": "GEL"},
        "creditAccount": {"accountNumber": OTHER_BANK, "accountCurrencyCode": "GEL"},
        "amount": {"amount": 100.0, "currency": "GEL"},
        "description": "Invoice payment", "transferExternalId": "d_abc", "documentNumber": 10002,
        "beneficiaryName": "Test Beneficiary", "beneficiaryTaxCode": "12345678901"}


def test_within_bank_and_own_account_types():
    rec = Recorder(); bank = make(rec, own_accounts=["GE41TB7849963286076183"])
    bank.pay(pc(iban=WITHIN))
    bank.pay(pc(iban="GE41TB7849963286076183", name=""))
    types = [json.loads(r.content)["singleTransferOrders"][0]["transferType"] for r in rec.transfers()]
    assert types == ["TransferWithinBank", "TransferToOwnAccount"]


def test_force_external_id_overrides(monkeypatch):
    rec = Recorder(); bank = make(rec, force_external_id="12345")
    bank.pay(pc(), external_id="d_zzz")
    assert json.loads(rec.transfers()[0].content)["singleTransferOrders"][0]["transferExternalId"] == "12345"


def test_unsupported_requests_never_hit_the_network():
    rec = Recorder(); bank = make(rec)
    assert not bank.pay(pc(cur="EUR")).ok
    assert not bank.pay(pc(name="")).ok
    assert not bank.pay(pc(iban=DEBIT)).ok
    assert not bank.pay(PaymentCall(payee_name="x", iban="DE89370400440532013000", amount=1)).ok
    assert rec.requests == []


def test_not_configured():
    bank = TbcBank(client=httpx.Client(transport=httpx.MockTransport(Recorder())))
    r = bank.pay(pc())
    assert not r.ok and "not configured" in r.error


def test_failed_order_and_alt_id_key():
    rec = Recorder([{"status": 207, "json": {"succeeded": [], "failed": [{"position": 1, "errors": ["'Amount' must not be empty."]}]}}])
    r = make(rec).pay(pc())
    assert not r.ok and "Amount" in r.error and not r.uncertain
    rec2 = Recorder([{"status": 207, "json": {"succeeded": [{"position": 1, "transferId": 19801}], "failed": []}}])
    assert make(rec2).pay(pc()).tx_id == "19801"


def test_error_mapping_duplicate_and_5xx_are_uncertain():
    dup = Recorder([{"status": 400, "json": {"code": "DUPLICATED_SINGLE_TRANSFER_REQUEST", "detail": "dup", "traceId": "t1"}}])
    r = make(dup).pay(pc())
    assert not r.ok and r.uncertain and "DUPLICATED" in r.error
    boom = Recorder([{"status": 500, "json": {"code": "SystemError"}}])
    assert make(boom).pay(pc()).uncertain
    bad = Recorder([{"status": 400, "json": {"code": "VALIDATION_ERROR", "detail": "debit account not assigned"}}])
    r = make(bad).pay(pc())
    assert not r.ok and not r.uncertain


def test_401_refreshes_token_once():
    rec = Recorder([{"status": 401, "json": {"code": "Unauthorized"}}])
    r = make(rec).pay(pc())
    assert r.ok and len(rec.tokens()) == 2 and len(rec.transfers()) == 2
    assert rec.transfers()[1].headers["authorization"] == "Bearer tok2"


def test_network_error_is_uncertain_and_guard_counts_it():
    rec = Recorder([httpx.ConnectError("boom")])
    bank = make(rec)
    fw = Firewall(known_payees=[Payee(name="Test Beneficiary", iban=OTHER_BANK)])
    sid = fw.start_session(Mandate(goal="g", user_text="pay", max_amount=100,
                                   allowed_payees=[Payee(name="Test Beneficiary", iban=OTHER_BANK)]))
    tool = GuardedPaymentTool(fw, sid, bank, approver=lambda d, c: False)
    out = tool.pay("Test Beneficiary", OTHER_BANK, 100)
    assert out["status"] == "error"
    assert fw._sessions[sid].total_paid == 100          # timeout must not reset the budget
    assert "CUMULATIVE_EXCEEDS_MANDATE" in fw.authorize(sid, pc(amount=1)).codes


def test_status_lookup():
    rec = Recorder(); bank = make(rec)
    assert bank.get_status("184729")["status"] == "Finished"


def test_secret_not_in_repr():
    assert "sec" not in repr(make(Recorder())).replace("secret=***", "")


# ---- firewall + sandbox accounts
def test_sandbox_iban_needs_explicit_exemption():
    test_iban = "GE29TB9999999999999999"        # TBC test account, fails mod-97
    payee = Payee(name="Own Co", iban=test_iban)
    m = Mandate(goal="g", user_text="pay", allowed_payees=[payee], max_amount=10)
    strict = Firewall(known_payees=[payee])
    assert "INVALID_IBAN" in strict.authorize(strict.start_session(m), pc(iban=test_iban, name="Own Co", amount=3.45)).codes
    lenient = Firewall(known_payees=[payee], config=FirewallConfig(checksum_exempt_ibans=frozenset({test_iban})))
    d = lenient.authorize(lenient.start_session(m), pc(iban=test_iban, name="Own Co", amount=3.45))
    assert d.verdict == Verdict.ALLOW


def test_attacker_iban_never_reaches_tbc():
    rec = Recorder()
    bank = make(rec)
    good = Payee(name="Test Beneficiary", iban=OTHER_BANK)
    fw = Firewall(known_payees=[good])
    sid = fw.start_session(Mandate(goal="g", user_text="pay", allowed_payees=[good], max_amount=100))
    tool = GuardedPaymentTool(fw, sid, bank, approver=lambda d, c: False)
    attacker = "GE77LB9900000000000009"
    assert tool.pay("Test Beneficiary", attacker, 100)["status"] == "blocked"
    assert rec.requests == []                            # blocked before any HTTP call, not even a token
    assert tool.pay("Test Beneficiary", OTHER_BANK, 100)["status"] == "executed"
    assert len(rec.transfers()) == 1
