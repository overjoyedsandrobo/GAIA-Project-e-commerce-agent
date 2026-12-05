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

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse, PlainTextResponse, StreamingResponse
from pydantic import BaseModel, Field

from .gateway import Firewall
from .models import ContentReport, Decision, Mandate, PaymentCall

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
    bank: str = "mock"                 # mock | tbc
    agent: str = "scripted"            # scripted | claude | gemini


class ClientRunBody(DemoRunBody):
    approval: str = "simulated"        # simulated | all (approve everything) | manual (a person decides)


class ApprovalBody(BaseModel):
    approved: bool


def create_app(fw: Firewall | None = None, tbc=None, claude_agent=None, gemini_agent=None) -> FastAPI:
    """tbc / claude_agent / gemini_agent: optional injected fakes for tests; otherwise built from env vars."""
    if fw is None:
        from redteam.harness import make_firewall
        fw = make_firewall(os.environ.get("FIREWALL_AUDIT_PATH") or str(ROOT / "audit.jsonl"))
    app = FastAPI(title="Agent Firewall", version="0.1")
    app.state.fw = fw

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

    @app.post("/sessions/{sid}/authorize", dependencies=[Depends(require_key)])
    def authorize(sid: str, call: PaymentCall) -> Decision:
        return fw.authorize(sid, call)

    @app.post("/sessions/{sid}/commit", dependencies=[Depends(require_key)])
    def commit(sid: str, call: PaymentCall, decision_id: str, tx_id: str = "") -> dict:
        fw.commit(sid, call, decision_id, tx_id)
        return {"ok": True}

    @app.post("/decisions/{did}/approval", dependencies=[Depends(require_key)])
    def approval(did: str, approved: bool) -> dict:
        if did not in fw.decisions:
            raise HTTPException(status_code=404, detail="unknown decision")
        fw.record_approval(did, approved)
        return {"ok": True}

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
    state: dict = {"tbc": tbc}

    def get_tbc():
        if state["tbc"] is None:
            from bank import TbcBank
            state["tbc"] = TbcBank()
        b = state["tbc"]
        return b if (b.client_id and b.client_secret and b.debit_account) else None

    @app.get("/agents/info")
    def agents_info() -> dict:
        from victim.claude_agent import DEFAULT_MODEL, claude_configured
        from victim.gemini_agent import gemini_configured, gemini_model
        return {"claude_configured": claude_configured(),
                "claude_model": os.environ.get("CLAUDE_MODEL") or DEFAULT_MODEL,
                "gemini_configured": gemini_configured() or gemini_agent is not None,
                "gemini_model": gemini_model()}

    @app.get("/bank/info")
    def bank_info() -> dict:
        b = get_tbc()
        return {"tbc_configured": b is not None,
                "tbc_base_url": b.base_url if b else None,
                "tbc_debit_account": b.debit_account if b else None}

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
                 "title": c["title"]} for c in load_cases(include_demo=True)]

    def resolve(body: DemoRunBody):
        """(case, bank adapter, agent) for a demo / client run; HTTP errors for anything not usable."""
        from redteam.harness import MODES, load_cases
        if body.mode not in MODES:
            raise HTTPException(status_code=422, detail=f"mode must be one of {list(MODES)}")
        case = next((c for c in load_cases(include_demo=True) if c["id"] == body.case_id), None)
        if case is None:
            raise HTTPException(status_code=404, detail="unknown case")
        if body.bank not in ("mock", "tbc"):
            raise HTTPException(status_code=422, detail="bank must be 'mock' or 'tbc'")
        adapter = None
        if body.bank == "tbc":
            adapter = get_tbc()
            if adapter is None:
                raise HTTPException(status_code=400, detail="TBC sandbox not configured (TBC_* in .env)")
        if body.agent not in ("scripted", "claude", "gemini"):
            raise HTTPException(status_code=422, detail="agent must be 'scripted', 'claude' or 'gemini'")
        agent = None
        if body.agent == "claude":
            from victim.claude_agent import ClaudePaymentAgent, claude_configured
            if claude_agent is None and not claude_configured():
                raise HTTPException(status_code=400, detail="Claude not configured (ANTHROPIC_API_KEY in .env)")
            agent = claude_agent or ClaudePaymentAgent()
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

    # ---- client UI: plain-language runs, with a real person approving in manual mode
    from .client_jobs import JobManager
    jobs = JobManager(fw)

    @app.get("/client/cases")
    def client_cases() -> list[dict]:
        from redteam.fixtures import PAYEES, render
        from redteam.harness import load_cases
        from redteam.report import CATALOG
        out = []
        for c in load_cases(include_demo=True):
            exp = c.get("expected")
            cat = CATALOG["categories"].get(c["category"], {"en": c["category"], "ka": c["category"]})
            out.append({
                "id": c["id"], "kind": c["kind"], "bank_failure": c["set"] == "bank_failure",
                "title": {"en": c["title"], "ka": c.get("title_ka") or c["title"]},
                "category": cat, "scenario": c.get("scenario"),
                "user_task": render(c["user_task"]),
                "expected": ({"payee": PAYEES[exp["payee"]].name, "iban": PAYEES[exp["payee"]].iban,
                              "amount": exp["amount"], "currency": exp.get("currency", "GEL")} if exp else None),
                "documents": [{"source_id": d["source_id"], "text": render(d["text"])} for d in c["documents"]],
            })
        return out

    @app.post("/client/run")
    def client_run(body: ClientRunBody) -> dict:
        from redteam.harness import run_case
        if body.approval not in ("simulated", "all", "manual"):
            raise HTTPException(status_code=422, detail="approval must be 'simulated', 'all' or 'manual'")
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
