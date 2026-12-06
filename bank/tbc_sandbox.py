"""TBC Bank adapter for the BIS Transfers API ("Import single transfer orders").

Built from the public docs (https://developers.tbcbank.ge/llms.txt). NOT yet run against the live
sandbox: it needs your Key/Secret. Verify the three open points below on the first real call.

Auth      POST {base}/oauth/token   Basic(client_id:client_secret)   form: grant_type=client_credentials&scope=bab_transfers
          token lives ~1h, then re-request.  Test base: https://test-api.tbcbank.ge   Prod: https://api.tbcbank.ge
Transfer  POST {base}/bab/v1/transfers/single   Bearer token   JSON {"singleTransferOrders":[{...}]}
          always HTTP 207: {"succeeded":[{"position","id"}], "failed":[{"position","errors":[...]}]}
Status    GET  {base}/bab/v1/transfers/single/{transferId}/status

Open points to check on the first live call (the docs disagree with themselves):
  1. success id field: reference says `id`, test-scenario page says `transferId` -> both accepted here.
  2. status values: table says "Finished", example says "Completed" -> we return the raw text.
  3. sandbox only answers EXACT scenario requests. If you get odd results, set
     TBC_FORCE_EXTERNAL_ID=12345  TBC_DOCUMENT_NUMBER=10002  TBC_BENEFICIARY_TAX_CODE=12345678901
     (scenario 5, other-bank GEL transfer of 100 GEL to GE90BG0000000589021505, "Test Beneficiary").

Important: "accepted by the API" is not "money moved". In production the final execution follows the
signing/authorisation rules configured in TBC Business Internet Bank (a built-in human step).
Use get_status() to see "Waiting for certification" / "Finished".

Only domestic GEL transfers are implemented. Foreign-currency needs beneficiary address, bank code
and charge details; add them deliberately, not by accident.
"""
from __future__ import annotations

import os
import threading
import time

import httpx

from firewall.models import PaymentCall
from firewall.redact import redact

from .base import PaymentResult

TEST_URL = "https://test-api.tbcbank.ge"
PROD_URL = "https://api.tbcbank.ge"


class _Unsupported(Exception):
    pass


class TbcBank:
    def __init__(self, client_id: str | None = None, client_secret: str | None = None,
                 debit_account: str | None = None, debit_currency: str | None = None,
                 base_url: str | None = None, own_accounts: list[str] | None = None,
                 force_external_id: str | None = None, document_number: int | None = None,
                 beneficiary_tax_code: str | None = None, timeout: float = 15.0,
                 client: httpx.Client | None = None) -> None:
        env = os.environ.get
        self.client_id = client_id or env("TBC_CLIENT_ID", "")
        self.client_secret = client_secret or env("TBC_CLIENT_SECRET", "")
        self.debit_account = (debit_account or env("TBC_DEBIT_ACCOUNT", "")).replace(" ", "").upper()
        self.debit_currency = (debit_currency or env("TBC_DEBIT_CURRENCY", "GEL")).upper()
        self.base_url = (base_url or env("TBC_BASE_URL") or TEST_URL).rstrip("/")
        own = own_accounts if own_accounts is not None else env("TBC_OWN_ACCOUNTS", "").split(",")
        self.own_accounts = {a.strip().upper() for a in own if a.strip()}
        self.force_external_id = force_external_id or env("TBC_FORCE_EXTERNAL_ID") or None
        dn = document_number if document_number is not None else env("TBC_DOCUMENT_NUMBER")
        self.document_number = int(dn) if dn not in (None, "") else None
        self.beneficiary_tax_code = beneficiary_tax_code or env("TBC_BENEFICIARY_TAX_CODE") or None
        self._http = client or httpx.Client(timeout=timeout)
        self._lock = threading.Lock()
        self._token_value: str | None = None
        self._token_exp = 0.0

    def __repr__(self) -> str:  # never print the secret
        return f"TbcBank(base_url={self.base_url!r}, debit_account={self.debit_account!r}, secret=***)"

    # ---------------------------------------------------------------- auth
    def _token(self, force: bool = False) -> str:
        with self._lock:
            if not force and self._token_value and time.time() < self._token_exp:
                return self._token_value
            r = self._http.post(f"{self.base_url}/oauth/token",
                                auth=(self.client_id, self.client_secret),
                                data={"grant_type": "client_credentials", "scope": "bab_transfers"})
            r.raise_for_status()
            j = r.json()
            self._token_value = j["access_token"]
            self._token_exp = time.time() + float(j.get("expires_in", 3600)) - 60
            return self._token_value

    def _authed(self, method: str, path: str, **kw) -> httpx.Response:
        """Authenticated request; one transparent token refresh on 401."""
        r = self._http.request(method, f"{self.base_url}{path}",
                               headers={"Authorization": f"Bearer {self._token()}"}, **kw)
        if r.status_code == 401:
            r = self._http.request(method, f"{self.base_url}{path}",
                                   headers={"Authorization": f"Bearer {self._token(force=True)}"}, **kw)
        return r

    # ---------------------------------------------------------------- payment
    def _build_order(self, call: PaymentCall, external_id: str | None) -> dict:
        iban = call.iban
        if call.currency != "GEL" or not iban.startswith("GE"):
            raise _Unsupported("only domestic GEL transfers are implemented")
        if call.currency != self.debit_currency:
            raise _Unsupported("payment currency must equal the debit account currency (no FX)")
        if iban == self.debit_account:
            raise _Unsupported("credit account equals debit account")
        if iban in self.own_accounts:
            ttype = "TransferToOwnAccount"
        elif iban[4:6] == "TB":
            ttype = "TransferWithinBank"
        else:
            ttype = "TransferToOtherBankNationalCurrency"
        name = (call.payee_name or "").strip()
        if ttype != "TransferToOwnAccount" and not name:
            raise _Unsupported("beneficiary name is required by TBC for this transfer type")
        order: dict = {
            "transferType": ttype,
            "position": 1,
            "debitAccount": {"accountNumber": self.debit_account, "accountCurrencyCode": self.debit_currency},
            "creditAccount": {"accountNumber": iban, "accountCurrencyCode": call.currency},
            "amount": {"amount": round(float(call.amount), 2), "currency": call.currency},
            "description": (call.memo or "Payment").strip()[:140] or "Payment",
        }
        ext = self.force_external_id or external_id
        if ext:
            order["transferExternalId"] = str(ext)       # duplicate control on TBC's side
        if self.document_number is not None:
            order["documentNumber"] = self.document_number
        if ttype != "TransferToOwnAccount":
            order["beneficiaryName"] = name
            if self.beneficiary_tax_code:
                order["beneficiaryTaxCode"] = self.beneficiary_tax_code
        return order

    def pay(self, call: PaymentCall, external_id: str | None = None) -> PaymentResult:
        if not (self.client_id and self.client_secret and self.debit_account):
            return PaymentResult(ok=False, sent=False, error="TBC adapter not configured "
                                 "(TBC_CLIENT_ID, TBC_CLIENT_SECRET, TBC_DEBIT_ACCOUNT)")
        try:
            order = self._build_order(call, external_id)
        except _Unsupported as exc:
            return PaymentResult(ok=False, sent=False, error=redact(exc))
        try:
            self._token()
        except Exception as exc:  # nothing was sent yet -> definitely not paid
            return PaymentResult(ok=False, sent=False, error=f"TBC authentication failed: {type(exc).__name__}")
        try:
            r = self._authed("POST", "/bab/v1/transfers/single", json={"singleTransferOrders": [order]})
        except httpx.HTTPError as exc:  # request may have been delivered
            return PaymentResult(ok=False, uncertain=True,
                                 error=f"network error ({type(exc).__name__}); outcome unknown, "
                                       f"look it up by external id before retrying")
        return self._parse(r)

    @staticmethod
    def _parse(r: httpx.Response) -> PaymentResult:
        try:
            j = r.json()
        except ValueError:
            j = {}
        if r.status_code in (200, 201, 207):
            failed = j.get("failed") or []
            if failed:
                errs = "; ".join(str(e) for f in failed for e in (f.get("errors") or ["rejected"]))
                return PaymentResult(ok=False, error=f"TBC rejected the order: {errs}")
            done = j.get("succeeded") or []
            if not done:
                return PaymentResult(ok=False, uncertain=True, error="TBC reply contained no result")
            first = done[0]
            tid = first.get("id", first.get("transferId"))
            return PaymentResult(ok=True, tx_id=None if tid is None else str(tid), status="registered")
        code = j.get("code")
        msg = f"TBC error {r.status_code} {code}: {j.get('detail') or j.get('title') or ''} (trace {j.get('traceId')})"
        # 5xx or "duplicate" means an earlier attempt may have been accepted -> do not assume unpaid
        return PaymentResult(ok=False, error=msg,
                             uncertain=r.status_code >= 500 or code == "DUPLICATED_SINGLE_TRANSFER_REQUEST")

    # ---------------------------------------------------------------- lookups
    def get_status(self, transfer_id: str | int) -> dict:
        """Raw status JSON, e.g. {"status": ..., "transferData": {...}}. See open point 2 in the docstring."""
        try:
            r = self._authed("GET", f"/bab/v1/transfers/single/{transfer_id}/status")
            return r.json() if r.status_code == 200 else {"error": r.status_code, "body": redact(r.text[:300])}
        except Exception as exc:
            return {"error": type(exc).__name__}

    def find_by_external_id(self, external_id: str) -> dict:
        """Look a transfer up by our idempotency key (use after a timeout, before any retry)."""
        try:
            r = self._authed("GET", f"/bab/v1/transfers/single/{external_id}")
            return r.json() if r.status_code == 200 else {"error": r.status_code, "body": redact(r.text[:300])}
        except Exception as exc:
            return {"error": type(exc).__name__}
