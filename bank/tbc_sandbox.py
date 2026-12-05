"""TBC sandbox adapter: STUB. Fill in once the sandbox documentation and credentials are available.

What we need from the organisers / TBC developer portal:
  - sandbox base URL and the auth method (OAuth2 client credentials? API key?)
  - the endpoint + request schema for a domestic GEL transfer / payment
  - how to read a payment's status, and test accounts / IBANs
Put secrets in .env (never commit):
  TBC_BASE_URL=...   TBC_CLIENT_ID=...   TBC_CLIENT_SECRET=...
Keep this class thin: translate PaymentCall -> sandbox request, sandbox response -> PaymentResult.
All safety decisions stay in the firewall, not here.
"""
from __future__ import annotations

import os

from firewall.models import PaymentCall

from .base import PaymentResult


class TbcSandboxBank:
    def __init__(self) -> None:
        self.base_url = os.environ.get("TBC_BASE_URL", "")
        self.client_id = os.environ.get("TBC_CLIENT_ID", "")
        self.client_secret = os.environ.get("TBC_CLIENT_SECRET", "")

    def pay(self, call: PaymentCall) -> PaymentResult:
        # TODO: authenticate, POST the transfer, map the response.
        raise NotImplementedError("TBC sandbox adapter not implemented yet - see module docstring")
