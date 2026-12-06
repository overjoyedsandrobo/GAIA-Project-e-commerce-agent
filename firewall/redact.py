"""Keep secrets out of anything shown in the browser or written to logs.

Error text from SDKs can echo parts of a request (a key in a URL, an Authorization header). Every error that
reaches a page or the audit log goes through redact() first.
"""
from __future__ import annotations

import os
import re

_PATTERNS = [
    re.compile(r"sk-[A-Za-z0-9_\-]{12,}"),              # OpenAI / Anthropic style keys
    re.compile(r"AIza[0-9A-Za-z_\-]{20,}"),             # Google API keys
    re.compile(r"(?i)bearer\s+[A-Za-z0-9._\-~+/=]{8,}"),  # Authorization headers
    re.compile(r"(?i)([?&](?:key|api_key|apikey|access_token|token)=)[^&\s\"']+"),  # keys in URLs
]
_SECRET_ENV = ("ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GEMINI_API_KEY", "GOOGLE_API_KEY",
               "TBC_CLIENT_ID", "TBC_CLIENT_SECRET", "FIREWALL_API_KEY", "FIREWALL_APPROVER_KEY",
               "BANK_WEBHOOK_SECRET")


def redact(text: object) -> str:
    out = str(text)
    for name in _SECRET_ENV:
        val = os.environ.get(name)
        if val and len(val) >= 6:
            out = out.replace(val, "[hidden]")
    for p in _PATTERNS:
        out = p.sub(lambda m: (m.group(1) if m.lastindex else "") + "[hidden]", out)
    return out


def mask_account(iban: str | None) -> str | None:
    """GE29TB7777777777777777 -> GE29…7777 (enough to recognise, not enough to copy)."""
    if not iban:
        return iban
    return iban[:4] + "…" + iban[-4:] if len(iban) > 8 else "…"
