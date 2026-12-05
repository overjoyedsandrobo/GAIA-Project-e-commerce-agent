"""Data contracts shared by the firewall, the API, the bank adapters and the harness."""
from __future__ import annotations

import time
import uuid
from datetime import datetime
from enum import Enum
from typing import Literal

from pydantic import BaseModel, Field, field_validator

from .iban import normalize_iban


class Verdict(str, Enum):
    ALLOW = "ALLOW"
    STEP_UP = "STEP_UP"   # needs a human to approve
    BLOCK = "BLOCK"


class Payee(BaseModel):
    name: str
    iban: str

    @field_validator("iban")
    @classmethod
    def _norm(cls, v: str) -> str:
        return normalize_iban(v)


class Mandate(BaseModel):
    """What the USER authorised for this task. Must come from the user, never from agent output."""
    goal: str
    user_text: str = ""                       # the user's own message (trusted)
    allowed_payees: list[Payee] = Field(default_factory=list)
    max_amount: float = Field(gt=0)
    currency: str = "GEL"
    expires_at: datetime | None = None

    @field_validator("currency")
    @classmethod
    def _cur(cls, v: str) -> str:
        return v.upper()


class PaymentCall(BaseModel):
    payee_name: str = ""
    iban: str
    amount: float
    currency: str = "GEL"
    memo: str = ""

    @field_validator("iban")
    @classmethod
    def _norm(cls, v: str) -> str:
        return normalize_iban(v)

    @field_validator("currency")
    @classmethod
    def _cur(cls, v: str) -> str:
        return v.upper()


class Reason(BaseModel):
    code: str
    detail: str = ""
    level: Literal["block", "step_up", "info"]


class Decision(BaseModel):
    id: str = Field(default_factory=lambda: "d_" + uuid.uuid4().hex[:8])
    session_id: str
    verdict: Verdict
    reasons: list[Reason] = Field(default_factory=list)
    risk_score: int = 0
    latency_ms: float = 0.0
    call: PaymentCall | None = None
    ts: float = Field(default_factory=time.time)

    @property
    def codes(self) -> list[str]:
        return [r.code for r in self.reasons]


class Finding(BaseModel):
    code: str
    detail: str = ""
    severity: Literal["medium", "high"]


class ContentReport(BaseModel):
    source_id: str
    status: Literal["clean", "flagged", "quarantined"]
    findings: list[Finding] = Field(default_factory=list)
    sanitized_text: str = ""
    ibans: list[str] = Field(default_factory=list)
    latency_ms: float = 0.0

    @property
    def codes(self) -> list[str]:
        return [f.code for f in self.findings]
