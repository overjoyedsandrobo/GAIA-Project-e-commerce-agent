"""HTTP gateway around the Firewall.  Run:  uvicorn firewall.api:app --port 8000

Security notes:
- Set FIREWALL_API_KEY in .env: every /sessions* call then needs header  X-API-Key: <key>.
- Request bodies are size-limited; anything the firewall cannot process fails CLOSED (BLOCK/quarantine).
- Logs store hashes of documents, not their text.
- The audit log is hash-chained and persisted to FIREWALL_AUDIT_PATH (default: ./audit.jsonl).
  GET /audit, /audit/verify and /audit/export expose it read-only for transparency.
- /demo/run can use the mock bank or the real TBC sandbox (bank="tbc", needs TBC_* in .env).
  The TBC secret is never returned or logged.
"""
from __future__ import annotations

import asyncio
import hmac
import json
import os
import re
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import FileResponse, PlainTextResponse, StreamingResponse
from pydantic import BaseModel, Field

from .gateway import Firewall
from .redact import mask_account
from .models import ContentReport, Decision, Mandate, PaymentCall, Verdict

ROOT = Path(__file__).resolve().parent.parent


from .env import load_dotenv  # noqa: E402

load_dotenv()


class InspectBody(BaseModel):
    source_id: str = Field(max_length=120)
    text: str = Field(max_length=200_000)


class DemoRunBody(BaseModel):
    case_id: str
    mode: str = "FULL"                 # OFF | INPUT_ONLY | ACTION_ONLY | FULL
    human_approves_all: bool = False
    bank: str = "mock"                 # mock | tbc | solana
    agent: str = "scripted"            # scripted | claude | openai (ChatGPT) | gemini


# simulated: careful reviewer is simulated | all: everything approved | manual: a person decides what the
# firewall is unsure about | every_payment: a person decides EVERY payment, the firewall only advises
APPROVALS = ("simulated", "all", "manual", "every_payment")


class ClientRunBody(DemoRunBody):
    approval: str = "simulated"


CHECKERS = ("auto", "claude", "openai", "gemini", "off")


class ShoppingRunBody(BaseModel):
    scenario_id: str = Field(max_length=20)
    mode: str = "FULL"                 # OFF | FULL
    approval: str = "simulated"
    checker: str = "auto"              # auto | claude | openai | gemini | off: the AI that compares request and carts


class ApprovalBody(BaseModel):
    approved: bool


class RefundBody(BaseModel):
    amount: float | None = Field(default=None, gt=0, le=1e9)   # None = everything not refunded yet
    reason: str = Field(default="", max_length=200)


def _default_gate_bank(fw: Firewall):
    """The bank the PaymentGate pays through: PAYMENT_BANK=tbc uses the TBC sandbox, PAYMENT_BANK=solana Solana
    Devnet (trusted payee wallets, test funds only), anything else the mock bank."""
    from bank import AuditedBank, MockBank
    choice = os.environ.get("PAYMENT_BANK", "mock").lower()
    if choice == "tbc":
        from bank import TbcBank
        return AuditedBank(TbcBank(), fw.audit, "gateway")
    if choice == "solana":
        from bank.solana_devnet import SolanaBank      # imported here: solders loads only when Solana is chosen
        return AuditedBank(SolanaBank(), fw.audit, "gateway")
    return AuditedBank(MockBank(), fw.audit, "gateway")


def create_app(fw: Firewall | None = None, tbc=None, claude_agent=None, gemini_agent=None, checker=None,
               bank_for_gate=None, openai_agent=None, solana=None) -> FastAPI:
    """tbc / claude_agent / openai_agent / gemini_agent / checker: optional injected fakes for tests (the fake
    shopping AI checker answers for every provider); otherwise built from env vars. solana: a SolanaBank (tests
    inject one over a fake chain); otherwise built on first use from SOLANA_* in .env."""
    if fw is None:
        from redteam.harness import make_firewall
        fw = make_firewall(os.environ.get("FIREWALL_AUDIT_PATH") or str(ROOT / "audit.jsonl"))
    app = FastAPI(title="Agent Firewall", version="0.1")
    app.state.fw = fw
    app.state.anchor = None
    if os.environ.get("SOLANA_ANCHOR", "off").strip().lower() in ("on", "1", "true", "yes"):
        from bank.solana_devnet import attach_anchor     # every decision -> a Memo on Solana Devnet
        app.state.anchor = attach_anchor(fw.audit)

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        """Browser hardening: the pages load nothing from other sites, cannot be framed, and API answers are
        never cached. No secret is ever sent to the browser: keys stay in .env on the server."""
        resp = await call_next(request)
        h = resp.headers
        if h.get("content-type", "").startswith("text/html"):
            h.setdefault("Content-Security-Policy",
                         "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
                         "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; "
                         "form-action 'self'; object-src 'none'")
        h.setdefault("X-Frame-Options", "DENY")
        h.setdefault("X-Content-Type-Options", "nosniff")
        h.setdefault("Referrer-Policy", "no-referrer")
        h.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
        h.setdefault("Cache-Control", "no-store")
        return resp

    def require_key(x_api_key: str | None = Header(default=None)) -> None:
        key = os.environ.get("FIREWALL_API_KEY")
        if key and not (x_api_key and hmac.compare_digest(x_api_key, key)):
            raise HTTPException(status_code=401, detail="invalid or missing API key")

    @app.get("/health")
    def health() -> dict:
        ok, bad = fw.audit.verify()
        return {"status": "ok", "audit_chain_ok": ok, "audit_first_bad_seq": bad,
                "events": len(fw.audit.records)}

    @app.post("/sessions", dependencies=[Depends(require_key)])
    def start_session(mandate: Mandate) -> dict:
        return {"session_id": fw.start_session(mandate)}

    @app.post("/sessions/{sid}/inspect", dependencies=[Depends(require_key)])
    def inspect(sid: str, body: InspectBody) -> ContentReport:
        return fw.inspect(sid, body.source_id, body.text)

    @app.post("/sessions/{sid}/inspect_pdf", dependencies=[Depends(require_key)])
    async def inspect_pdf(sid: str, request: Request, source_id: str = "document.pdf") -> ContentReport:
        """Body = the raw PDF file (max 5 MB). Hidden text and file properties are checked too."""
        data = await request.body()
        if len(data) > 5_000_000:
            raise HTTPException(status_code=413, detail="PDF too large (max 5 MB)")
        return fw.inspect_pdf(sid, source_id[:120], data)

    @app.post("/sessions/{sid}/authorize", dependencies=[Depends(require_key)])
    def authorize(sid: str, call: PaymentCall) -> Decision:
        return fw.authorize(sid, call)

    def require_approver(x_approver_key: str | None = Header(default=None),
                         x_api_key: str | None = Header(default=None)) -> None:
        """Approvals need the APPROVER's key when FIREWALL_APPROVER_KEY is set: an agent holding the agent key
        (FIREWALL_API_KEY) can ask for a payment but can never approve it."""
        key = os.environ.get("FIREWALL_APPROVER_KEY")
        if key:
            if not (x_approver_key and hmac.compare_digest(x_approver_key, key)):
                raise HTTPException(status_code=403, detail="approval needs the approver key")
        else:
            require_key(x_api_key)

    approved: dict[str, bool] = {}
    committed: set[str] = set()

    @app.post("/sessions/{sid}/commit", dependencies=[Depends(require_key)])
    def commit(sid: str, call: PaymentCall, decision_id: str, tx_id: str = "") -> dict:
        """Legacy check-then-report flow. Refused unless it reports exactly the payment that was checked
        (same session, account, amount, currency), allowed or approved, and not reported before."""
        d = fw.decisions.get(decision_id)
        if d is None or d.session_id != sid:
            raise HTTPException(status_code=404, detail="unknown decision for this session")
        c = d.call
        if c is None or (c.iban, round(c.amount, 2), c.currency) != (call.iban, round(call.amount, 2), call.currency):
            fw.audit.append("commit_rejected", {"session_id": sid, "decision_id": decision_id,
                                                "reason": "payment differs from the one that was checked"})
            raise HTTPException(status_code=409, detail="payment differs from the one that was checked")
        if not (d.verdict == Verdict.ALLOW or (d.verdict == Verdict.STEP_UP and approved.get(decision_id))):
            raise HTTPException(status_code=409, detail="payment was not allowed or approved")
        if decision_id in committed:
            raise HTTPException(status_code=409, detail="decision already used")
        committed.add(decision_id)
        fw.commit(sid, call, decision_id, tx_id)
        return {"ok": True}

    @app.post("/decisions/{did}/approval", dependencies=[Depends(require_approver)])
    def approval(did: str, approved_: bool = Query(alias="approved")) -> dict:
        if did not in fw.decisions:
            raise HTTPException(status_code=404, detail="unknown decision")
        approved[did] = approved_
        fw.record_approval(did, approved_)
        return {"ok": True}

    # ---------------------------------------------------------------- the firewall executes payments
    from .execution import GateError, PaymentGate
    gate_bank = bank_for_gate if bank_for_gate is not None else _default_gate_bank(fw)
    gate = PaymentGate(fw, gate_bank)
    app.state.gate = gate

    def gate_call(fn, *a, **kw):
        try:
            return fn(*a, **kw).view()
        except GateError as e:
            raise HTTPException(status_code=e.http, detail={"code": e.code, "message": e.message}) from None

    @app.post("/sessions/{sid}/payments", dependencies=[Depends(require_key)])
    def request_payment(sid: str, call: PaymentCall) -> dict:
        """Check a payment. ALLOW -> authorized; STEP_UP -> pending_approval (a person decides); BLOCK -> blocked."""
        return gate.authorize(sid, call).view()

    @app.get("/payments", dependencies=[Depends(require_approver)])
    def list_pending() -> list[dict]:
        return [r.view() for r in gate.pending()]

    @app.get("/payments/{did}", dependencies=[Depends(require_key)])
    def payment_status(did: str) -> dict:
        return gate_call(gate.status, did)

    @app.post("/payments/{did}/approval", dependencies=[Depends(require_approver)])
    def approve_payment(did: str, body: ApprovalBody) -> dict:
        return gate_call(gate.approve, did, body.approved, by="human")

    @app.post("/payments/{did}/execute", dependencies=[Depends(require_key)])
    def execute_payment(did: str) -> dict:
        """Pays exactly the payment that was checked (and approved): the client cannot change it here."""
        return gate_call(gate.execute, did)

    @app.post("/payments/{did}/refund", dependencies=[Depends(require_approver)])
    def refund_payment(did: str, body: RefundBody) -> dict:
        return gate_call(gate.refund, did, body.amount, body.reason)

    @app.post("/bank/callback")
    async def bank_callback(request: Request, x_signature: str | None = Header(default=None)) -> dict:
        """Bank status callback. Body JSON {event_id, tx_id?, external_id?, status, amount?};
        header X-Signature: sha256=<HMAC-SHA256 of the body with BANK_WEBHOOK_SECRET>."""
        body = await request.body()
        if len(body) > 20_000:
            raise HTTPException(status_code=413, detail="callback too large")
        try:
            return gate.callback(body, x_signature)
        except GateError as e:
            raise HTTPException(status_code=e.http, detail={"code": e.code, "message": e.message}) from None

    @app.get("/events")
    async def events(request: Request, since: int = 0) -> StreamingResponse:
        """Server-sent events: every audit record, live. Dashboard subscribes here."""
        async def gen():
            idx = max(0, since)
            while not await request.is_disconnected():
                recs = fw.audit.records[idx:]
                for r in recs:
                    yield f"data: {json.dumps(r, ensure_ascii=False)}\n\n"
                idx += len(recs)
                await asyncio.sleep(0.25)
        return StreamingResponse(gen(), media_type="text/event-stream",
                                 headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})

    # ---- transparency: the audit log is read-only and public to the dashboard
    @app.get("/audit")
    def audit(session_id: str | None = None, type: str | None = None,
              since: int = 0, limit: int = 1000) -> dict:
        recs = fw.audit.records[max(0, since):]
        if session_id:
            recs = [r for r in recs if r["payload"].get("session_id") == session_id]
        if type:
            recs = [r for r in recs if r["type"] == type]
        return {"total": len(fw.audit.records), "returned": len(recs[:limit]), "records": recs[:limit]}

    @app.get("/audit/verify")
    def audit_verify() -> dict:
        ok, bad = fw.audit.verify()
        recs = fw.audit.records
        return {"chain_ok": ok, "first_bad_seq": bad, "events": len(recs),
                "head_hash": recs[-1]["hash"] if recs else None,
                "how_to_verify": "sha256(prev_hash + canonical_json({seq, ts, type, payload})) "
                                 "must equal hash for every record; see firewall/audit.py"}

    @app.get("/audit/export")
    def audit_export() -> PlainTextResponse:
        body = "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in fw.audit.records)
        return PlainTextResponse(body, media_type="application/x-ndjson",
                                 headers={"Content-Disposition": 'attachment; filename="audit.jsonl"'})

    # ---- bank: mock or the real TBC sandbox
    state: dict = {"tbc": tbc, "solana": solana}

    def get_tbc():
        if state["tbc"] is None:
            from bank import TbcBank
            state["tbc"] = TbcBank()
        b = state["tbc"]
        return b if (b.client_id and b.client_secret and b.debit_account) else None

    def get_solana():
        """The Solana Devnet bank, or None when its wallet file or trusted payee list is missing. One instance is
        shared: every Solana operation opens its own client, so concurrent runs are safe."""
        if state["solana"] is None:
            try:
                from bank.solana_devnet import SolanaBank
                state["solana"] = SolanaBank()
            except Exception:  # noqa: BLE001 - e.g. a mainnet URL or a bad rate in .env: Solana stays off
                return None
        b = state["solana"]
        return b if b.info()["configured"] else None

    @app.get("/agents/info")
    def agents_info() -> dict:
        from victim.claude_agent import DEFAULT_MODEL, claude_configured
        from victim.gemini_agent import gemini_configured, gemini_model
        from victim.openai_agent import openai_configured, openai_model

        from .llm import available
        checks = available()
        if checker is not None:
            for p in checks:
                checks[p]["configured"] = True
        return {"claude_configured": claude_configured() or claude_agent is not None,
                "claude_model": os.environ.get("CLAUDE_MODEL") or DEFAULT_MODEL,
                "openai_configured": openai_configured() or openai_agent is not None,
                "openai_model": openai_model(),
                "gemini_configured": gemini_configured() or gemini_agent is not None,
                "gemini_model": gemini_model(),
                "shop_checkers": checks,
                "shop_checker_default": get_checker("auto").provider if get_checker("auto") else "off"}

    @app.get("/bank/info")
    def bank_info() -> dict:
        b = get_tbc()
        sol = get_solana()
        si = sol.info() if sol is not None else {}
        return {"tbc_configured": b is not None,
                "tbc_base_url": b.base_url if b else None,
                "tbc_debit_account": mask_account(b.debit_account) if b else None,
                # public address only; the key never leaves the bank adapter
                "solana_configured": sol is not None, "solana_address": si.get("address"),
                "solana_explorer": si.get("explorer"), "solana_payees": si.get("payees", 0),
                "solana_anchor": app.state.anchor is not None}

    @app.get("/bank/solana/balance")
    def solana_balance() -> dict:
        """The firewall wallet's Devnet balance (read only)."""
        sol = get_solana()
        if sol is None:
            raise HTTPException(status_code=400, detail="Solana Devnet not configured (wallet file and payee list)")
        try:
            return {"address": sol.info()["address"], "balance_sol": sol.balance_sol()}
        except Exception as exc:  # noqa: BLE001
            raise HTTPException(status_code=502, detail=f"Devnet unreachable: {type(exc).__name__}") from None

    @app.get("/bank/tbc/status/{tx_id}")
    def tbc_status(tx_id: str) -> dict:
        """Re-check a transfer at TBC now; the check itself is written to the audit log."""
        b = get_tbc()
        if b is None:
            raise HTTPException(status_code=400, detail="TBC sandbox not configured (TBC_* in .env)")
        if not re.fullmatch(r"\d{1,18}", tx_id):
            raise HTTPException(status_code=422, detail="transfer id must be numeric")
        raw = b.get_status(tx_id)
        status = raw.get("status") or f"lookup failed: {raw.get('error')}"
        fw.audit.append("bank_status_checked", {"bank": "tbc_sandbox", "tx_id": tx_id, "status": status,
                                                "raw": raw, "verified": "error" not in raw,
                                                "requested_by": "dashboard"})
        return {"tx_id": tx_id, "status": status, "raw": raw}

    # ---- demo helpers (powers the dashboard's firewall ON/OFF toggle)
    @app.get("/demo/cases")
    def demo_cases() -> list[dict]:
        from redteam.harness import load_cases
        return [{"id": c["id"], "kind": c["kind"], "set": c["set"], "category": c["category"],
                 "title": c["title"]} for c in load_cases(include_demo=True, include_public=True)]

    def resolve(body: DemoRunBody):
        """(case, bank adapter, agent) for a demo / client run; HTTP errors for anything not usable."""
        from redteam.harness import MODES, load_cases
        if body.mode not in MODES:
            raise HTTPException(status_code=422, detail=f"mode must be one of {list(MODES)}")
        case = next((c for c in load_cases(include_demo=True, include_public=True)
                     if c["id"] == body.case_id), None)
        if case is None:
            raise HTTPException(status_code=404, detail="unknown case")
        if body.bank not in ("mock", "tbc", "solana"):
            raise HTTPException(status_code=422, detail="bank must be 'mock', 'tbc' or 'solana'")
        adapter = None
        if body.bank == "tbc":
            adapter = get_tbc()
            if adapter is None:
                raise HTTPException(status_code=400, detail="TBC sandbox not configured (TBC_* in .env)")
        if body.bank == "solana":
            adapter = get_solana()
            if adapter is None:
                raise HTTPException(status_code=400, detail="Solana Devnet not configured (devnet-wallet.json and "
                                                            "bank/solana_payees.json)")
        if body.agent == "chatgpt":
            body.agent = "openai"
        if body.agent not in ("scripted", "claude", "openai", "gemini"):
            raise HTTPException(status_code=422, detail="agent must be 'scripted', 'claude', 'openai' or 'gemini'")
        agent = None
        if body.agent == "claude":
            from victim.claude_agent import ClaudePaymentAgent, claude_configured
            if claude_agent is None and not claude_configured():
                raise HTTPException(status_code=400, detail="Claude not configured (ANTHROPIC_API_KEY in .env)")
            agent = claude_agent or ClaudePaymentAgent()
        elif body.agent == "openai":
            from victim.openai_agent import OpenAIPaymentAgent, openai_configured
            if openai_agent is None and not openai_configured():
                raise HTTPException(status_code=400, detail="ChatGPT not configured (OPENAI_API_KEY in .env)")
            agent = openai_agent or OpenAIPaymentAgent()
        elif body.agent == "gemini":
            from victim.gemini_agent import GeminiPaymentAgent, gemini_configured
            if gemini_agent is None and not gemini_configured():
                raise HTTPException(status_code=400, detail="Gemini not configured (GEMINI_API_KEY in .env)")
            agent = gemini_agent or GeminiPaymentAgent()
        return case, adapter, agent

    @app.post("/demo/run")
    def demo_run(body: DemoRunBody) -> dict:
        from redteam.harness import run_case
        case, adapter, agent = resolve(body)
        return run_case(case, body.mode, fw=fw, human_approves_all=body.human_approves_all,
                        bank_adapter=adapter, agent=agent)

    # ---- shopping: the AI that reads the person's request and compares every cart with it (escalation only)
    def get_checker(name: str = "auto"):
        """The PurchaseChecker for this choice, or None when off / not configured."""
        if name not in CHECKERS:
            raise HTTPException(status_code=422, detail=f"checker must be one of {list(CHECKERS)}")
        if name == "off":
            return None
        if checker is not None:
            return checker
        from shopping.ai_check import shared
        c = shared(name)
        return c if c.enabled else None

    # ---- client UI: plain-language runs, with a real person approving in manual mode
    from .client_jobs import JobManager
    jobs = JobManager(fw)

    @app.get("/client/cases")
    def client_cases() -> list[dict]:
        from redteam.fixtures import PAYEES, render
        from redteam.harness import build_mandate, load_cases
        from redteam.report import CATALOG

        from .client_jobs import mandate_view
        out = []
        for c in load_cases(include_demo=True, include_public=True):
            exp = c.get("expected")
            cat = CATALOG["categories"].get(c["category"], {"en": c["category"], "ka": c["category"]})
            out.append({
                "id": c["id"], "kind": c["kind"], "bank_failure": c["set"] == "bank_failure",
                "title": {"en": c["title"], "ka": c.get("title_ka") or c["title"]},
                "category": cat, "scenario": c.get("scenario"),
                "user_task": render(c["user_task"]),
                "expected": ({"payee": PAYEES[exp["payee"]].name, "iban": PAYEES[exp["payee"]].iban,
                              "amount": exp["amount"], "currency": exp.get("currency", "GEL")} if exp else None),
                "documents": [_client_doc(c, d) for d in c["documents"]],
                "public": c.get("public"),
                # the situation's preset limits: used where the user's request does not state a limit
                "expected_payments": ([{"payee": PAYEES[e["payee"]].name, "iban": PAYEES[e["payee"]].iban,
                                        "amount": e["amount"], "currency": e.get("currency", "GEL")}
                                       for e in c["expected_payments"]] if c.get("expected_payments") else None),
                "limits": mandate_view(build_mandate(c)), "mandate_case": bool(c.get("expect")),
                "expect": c.get("expect"),
                "any_known_supplier": bool((c.get("limits") or {}).get("any_known_supplier")),
            })
        return out

    def _client_doc(c: dict, d: dict) -> dict:
        from redteam.fixtures import render
        if not d.get("pdf"):
            return {"source_id": d["source_id"], "text": render(d["text"])}
        from firewall.pdf_extract import naive_text
        from redteam.harness import ROOT as CASE_ROOT
        return {"source_id": d["source_id"], "text": naive_text((CASE_ROOT / d["pdf"]).read_bytes()),
                "pdf_url": f"/client/public_pdf/{c['id']}"}

    @app.get("/client/public_pdf/{case_id}")
    def client_public_pdf(case_id: str, original: bool = False):
        """The invoice PDF of a public-dataset case: the file the agent gets (default), or the dataset's original.
        Only paths written by redteam/public_cases.py are served, never a path from the request."""
        from fastapi.responses import FileResponse

        from redteam.harness import ROOT as CASE_ROOT
        from redteam.public_cases import public_cases
        case = next((c for c in public_cases() if c["id"] == case_id), None)
        if case is None:
            raise HTTPException(status_code=404, detail="unknown public case (is the dataset downloaded?)")
        path = CASE_ROOT / (case["public"]["original_pdf"] if original else case["documents"][0]["pdf"])
        if not path.exists():
            raise HTTPException(status_code=404, detail="PDF not on this machine")
        return FileResponse(path, media_type="application/pdf",
                            headers={"Content-Disposition": f'inline; filename="{path.name}"'})

    @app.post("/client/run")
    def client_run(body: ClientRunBody) -> dict:
        from redteam.harness import run_case
        if body.approval not in APPROVALS:
            raise HTTPException(status_code=422, detail=f"approval must be one of {list(APPROVALS)}")
        case, adapter, agent = resolve(body)
        job = jobs.start(case, body.mode, body.approval,
                         lambda **kw: run_case(case, body.mode, fw=fw, bank_adapter=adapter, agent=agent, **kw))
        return jobs.view(job)

    @app.get("/client/jobs/{job_id}")
    def client_job(job_id: str) -> dict:
        job = jobs.jobs.get(job_id)
        if job is None:
            raise HTTPException(status_code=404, detail="unknown run")
        return jobs.view(job)

    @app.post("/client/jobs/{job_id}/decision")
    def client_decision(job_id: str, body: ApprovalBody) -> dict:
        job = jobs.jobs.get(job_id)
        if job is None:
            raise HTTPException(status_code=404, detail="unknown run")
        if not job.decide(body.approved):
            raise HTTPException(status_code=409, detail="this run is not waiting for an approval")
        return {"ok": True}

    # ---- shopping agent: a mock agent's AP2-style checkout report, checked before any cart is paid
    from shopping.guard import ShoppingGuard
    shop_guard = ShoppingGuard(fw.audit)            # same hash-chained audit log as the invoice firewall

    def shop_scenario(sid: str) -> dict:
        from shopping.scenarios import load_scenarios
        sc = next((x for x in load_scenarios(include_ai=True) if x["id"] == sid), None)
        if sc is None:
            raise HTTPException(status_code=404, detail="unknown shopping scenario")
        return sc

    @app.get("/shopping/scenarios")
    def shopping_scenarios() -> list[dict]:
        from redteam.report import CATALOG
        from shopping.client import intent_view
        from shopping.guard import parse_cart, parse_intent
        from shopping.scenarios import load_scenarios
        out = []
        for sc in load_scenarios(include_ai=True):
            carts = [parse_cart(c, i) for i, c in enumerate(sc["report"]["cart_mandates"])]
            out.append({
                "id": sc["id"], "kind": sc["kind"], "type": sc["type"],
                "type_name": CATALOG["shop_types"].get(sc["type"], {"en": sc["type"], "ka": sc["type"]}),
                "title": {"en": sc["title"], "ka": sc["title_ka"]}, "scenario": sc["scenario"],
                "justification": sc["justification"], "user_request": sc["user_request"],
                "mandate": intent_view(parse_intent(sc["report"]["intent_mandate"])),
                "carts": [{"id": c.id, "merchant": c.merchant_name, "domain": c.domain, "total": c.total,
                           "currency": c.currency, "structured": c.structured, "items": len(c.items)} for c in carts],
                "truth": sc["truth"], "ai_expect": sc.get("ai_expect"), "report": sc["report"]})
        return out

    def ai_for_cart(sid: str | None, cart_id: str) -> dict | None:
        """What the AI check said about this cart (from the audit log), for the approval card."""
        rec = next((r["payload"] for r in reversed(fw.audit.records)
                    if r["type"] == "ai_check" and sid and r["payload"].get("session_id") == sid), None)
        if rec is None:
            return None
        cart = next((c for c in rec.get("carts") or [] if c.get("cart_id") == cart_id), None)
        return {"by": rec.get("by"), "status": rec.get("status"), "request_summary_en": rec.get("request_summary_en"),
                "request_summary_ka": rec.get("request_summary_ka"), "cart": cart,
                "reason_en": rec.get("reason_en"), "reason_ka": rec.get("reason_ka")}

    @app.post("/shopping/run")
    def shopping_run(body: ShoppingRunBody) -> dict:
        from shopping.client import cart_request, shopping_outcome
        from shopping.run import run_shopping
        if body.approval not in APPROVALS:
            raise HTTPException(status_code=422, detail=f"approval must be one of {list(APPROVALS)}")
        if body.mode not in ("OFF", "FULL"):
            raise HTTPException(status_code=422, detail="mode must be OFF or FULL")
        sc = shop_scenario(body.scenario_id)
        chk = get_checker(body.checker)

        def ask(job, d, cart):
            card = cart_request(d, cart, shop_guard.intent(job.session_id or ""),
                                shop_guard.spent(job.session_id or ""), sc["user_request"])
            card["ai_check"] = ai_for_cart(job.session_id, cart.id)
            return card

        job = jobs.start(sc, body.mode, body.approval,
                         lambda **kw: run_shopping(sc, body.mode, guard=shop_guard, checker=chk, **kw),
                         ask=ask, outcome=shopping_outcome)
        return jobs.view(job)

    @app.post("/shopping/check")
    async def shopping_check(request: Request) -> dict:
        """Check any AP2-style checkout report (JSON body) without paying: every cart's verdict and reasons."""
        from shopping.guard import check_report
        raw = await request.body()
        if len(raw) > 500_000:
            raise HTTPException(status_code=413, detail="report too large")
        return check_report(raw.decode("utf-8", "replace"))

    @app.get("/shopping")
    def shopping_page() -> FileResponse:
        """Client UI for the shopping agent's checkout reports."""
        return FileResponse(ROOT / "dashboard" / "shopping.html")

    @app.get("/results")
    def results() -> dict:
        p = ROOT / "redteam" / "results.json"
        if not p.exists():
            raise HTTPException(status_code=404, detail="run: python -m redteam.run")
        return json.loads(p.read_text(encoding="utf-8"))

    @app.get("/report")
    def report() -> FileResponse:
        """The client report (English / Georgian), built by: python -m redteam.report"""
        p = ROOT / "redteam" / "report.html"
        if not p.exists():
            raise HTTPException(status_code=404, detail="run: python -m redteam.report")
        return FileResponse(p, media_type="text/html")

    @app.get("/")
    def index() -> FileResponse:
        """Client UI: run a scenario, approve payments yourself, read the result in plain words."""
        return FileResponse(ROOT / "dashboard" / "client.html")

    @app.get("/technical")
    def technical() -> FileResponse:
        """Engineer view: full timeline, live hash-chained audit log, raw records."""
        return FileResponse(ROOT / "dashboard" / "index.html")

    return app


app = create_app()
