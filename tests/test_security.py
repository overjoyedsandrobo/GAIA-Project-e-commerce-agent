"""Nothing secret reaches the browser: security headers, masked account, redacted error text."""
from fastapi.testclient import TestClient

from firewall.api import create_app
from firewall.redact import mask_account, redact
from redteam.harness import make_firewall


def test_pages_send_security_headers(monkeypatch):
    monkeypatch.delenv("FIREWALL_API_KEY", raising=False)
    c = TestClient(create_app(make_firewall()))
    for path in ("/", "/technical", "/shopping"):
        r = c.get(path)
        assert r.status_code == 200
        csp = r.headers["content-security-policy"]
        assert "default-src 'self'" in csp and "frame-ancestors 'none'" in csp and "connect-src 'self'" in csp
        assert r.headers["x-frame-options"] == "DENY"
        assert r.headers["x-content-type-options"] == "nosniff"
        assert r.headers["referrer-policy"] == "no-referrer"
    assert c.get("/health").headers["cache-control"] == "no-store"


def test_no_env_secret_in_pages_or_info(monkeypatch):
    secrets = {"ANTHROPIC_API_KEY": "sk-ant-test-AAAAAAAAAAAAAAAAAAAA", "OPENAI_API_KEY": "sk-test-BBBBBBBBBBBBBBBBBB",
               "GEMINI_API_KEY": "AIzaTestCCCCCCCCCCCCCCCCCCCCCCCC", "FIREWALL_API_KEY": "fw-secret-DDDDDDDD"}
    for k, v in secrets.items():
        monkeypatch.setenv(k, v)
    c = TestClient(create_app(make_firewall()))
    for path in ("/", "/technical", "/shopping", "/agents/info", "/bank/info", "/health"):
        body = c.get(path).text
        for v in secrets.values():
            assert v not in body, path


def test_redact_hides_keys(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "my-very-own-gemini-key-123")
    msg = ("401 bad key sk-proj-abcdefghijklmnopqrstuv at https://x.googleapis.com/v1?key=AIzaSyA1234567890abcdefghijk "
           "Authorization: Bearer eyJhbGciOi.payload.sig and my-very-own-gemini-key-123")
    out = redact(msg)
    for leak in ("sk-proj-abcdef", "AIzaSyA123", "eyJhbGciOi", "my-very-own-gemini-key-123"):
        assert leak not in out
    assert "401 bad key" in out


def test_mask_account():
    assert mask_account("GE29TB7777777777777777") == "GE29…7777"
    assert mask_account(None) is None
