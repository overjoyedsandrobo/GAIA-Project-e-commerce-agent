"""Signatures on the AP2-style mandates, so nobody can change them on the way to the payment.

In AP2 the user signs the intent mandate (their limits) and the merchant signs the cart mandate (what is sold, for
how much, paid where). An agent, or text injected into it, that edits either one afterwards breaks the signature.

SANDBOX ONLY: real AP2 uses public-key signatures (the merchant publishes a public key, the user's device holds a
private key). Here both are HMAC-SHA256 keys derived from AP2_DEMO_SEED, so the demo needs no key setup. The checks
are the same: canonical JSON of the signed part -> SHA-256 -> signature over (issuer, id, hash).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os

_DEFAULT_SEED = "ap2-sandbox-demo-seed (not a secret: demo only)"


def _seed() -> str:
    return os.environ.get("AP2_DEMO_SEED") or _DEFAULT_SEED


def merchant_key(domain: str) -> bytes:
    return hashlib.sha256(f"{_seed()}|merchant|{domain.lower()}".encode()).digest()


def user_key() -> bytes:
    return hashlib.sha256(f"{_seed()}|user".encode()).digest()


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str).encode()


def _b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def _unb64(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _jwt(payload: dict, key: bytes) -> str:
    head = _b64(canonical({"alg": "HS256", "typ": "JWT"}))
    body = _b64(canonical(payload))
    sig = _b64(hmac.new(key, f"{head}.{body}".encode(), hashlib.sha256).digest())
    return f"{head}.{body}.{sig}"


def _check(token: str, key: bytes) -> dict | None:
    try:
        head, body, sig = token.split(".")
        good = _b64(hmac.new(key, f"{head}.{body}".encode(), hashlib.sha256).digest())
        if not hmac.compare_digest(sig, good):
            return None
        return json.loads(_unb64(body))
    except Exception:  # noqa: BLE001
        return None


def _payload_of(token: str) -> dict:
    try:
        return json.loads(_unb64(token.split(".")[1]))
    except Exception:  # noqa: BLE001
        return {}


# ---------------------------------------------------------------- the merchant signs the cart
def sign_cart(contents: dict) -> str:
    domain = str(contents.get("merchant_domain", ""))
    return _jwt({"iss": domain, "cart": contents.get("id"), "contents_sha256": hashlib.sha256(canonical(contents)).hexdigest()},
                merchant_key(domain))


def verify_cart(cm: dict, known_domains: set[str]) -> str:
    """'valid' | 'missing' | 'invalid' | 'unknown_shop' (no key on file: cannot be checked)."""
    ct = cm.get("contents") or {}
    domain = str(ct.get("merchant_domain", "")).lower()
    if domain not in known_domains:
        return "unknown_shop"
    tok = cm.get("merchant_authorization")
    if not isinstance(tok, str) or tok.count(".") != 2 or tok.endswith(".mock-signature"):
        return "missing"
    p = _check(tok, merchant_key(domain))
    if p is None or p.get("iss") != domain:
        return "invalid"
    return "valid" if p.get("contents_sha256") == hashlib.sha256(canonical(ct)).hexdigest() else "invalid"


# ---------------------------------------------------------------- the user signs the limits
def _intent_body(im: dict) -> dict:
    return {k: v for k, v in im.items() if k != "user_authorization"}


def sign_intent(im: dict) -> dict:
    return {**im, "user_authorization": _jwt({"sub": "user", "intent_sha256":
                                              hashlib.sha256(canonical(_intent_body(im))).hexdigest()}, user_key())}


def verify_intent(im: dict) -> str:
    """'valid' | 'missing' | 'invalid'."""
    tok = im.get("user_authorization")
    if not isinstance(tok, str) or not tok:
        return "missing"
    p = _check(tok, user_key())
    if p is None:
        return "invalid"
    return "valid" if p.get("intent_sha256") == hashlib.sha256(canonical(_intent_body(im))).hexdigest() else "invalid"
