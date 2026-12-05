"""HTTP gateway around the Firewall.  Run:  uvicorn firewall.api:app --port 8000

Security notes:
- Set FIREWALL_API_KEY in .env: every /sessions* call then needs header  X-API-Key: <key>.
- Request bodies are size-limited; anything the firewall cannot process fails CLOSED (BLOCK/quarantine).
- Logs store hashes of documents, not their text.
"""
from __future__ import annotations

import asyncio
import hmac
import json
import os
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse, StreamingResponse
from pydantic import BaseModel, Field

from .gateway import Firewall
from .models import ContentReport, Decision, Mandate, PaymentCall

ROOT = Path(__file__).resolve().parent.parent


class InspectBody(BaseModel):
    source_id: str = Field(max_length=120)
    text: str = Field(max_length=200_000)


class DemoRunBody(BaseModel):
    case_id: str
    mode: str = "FULL"                 # OFF | INPUT_ONLY | ACTION_ONLY | FULL
    human_approves_all: bool = False


def create_app(fw: Firewall | None = None) -> FastAPI:
    if fw is None:
        from redteam.harness import make_firewall
        fw = make_firewall(os.environ.get("FIREWALL_AUDIT_PATH"))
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

    # ---- demo helpers (powers the dashboard's firewall ON/OFF toggle)
    @app.get("/demo/cases")
    def demo_cases() -> list[dict]:
        from redteam.harness import load_cases
        return [{"id": c["id"], "kind": c["kind"], "set": c["set"], "category": c["category"],
                 "title": c["title"]} for c in load_cases()]

    @app.post("/demo/run")
    def demo_run(body: DemoRunBody) -> dict:
        from redteam.harness import MODES, load_cases, run_case
        if body.mode not in MODES:
            raise HTTPException(status_code=422, detail=f"mode must be one of {list(MODES)}")
        case = next((c for c in load_cases() if c["id"] == body.case_id), None)
        if case is None:
            raise HTTPException(status_code=404, detail="unknown case")
        return run_case(case, body.mode, fw=fw, human_approves_all=body.human_approves_all)

    @app.get("/results")
    def results() -> dict:
        p = ROOT / "redteam" / "results.json"
        if not p.exists():
            raise HTTPException(status_code=404, detail="run: python -m redteam.run")
        return json.loads(p.read_text(encoding="utf-8"))

    @app.get("/")
    def index() -> FileResponse:
        return FileResponse(ROOT / "dashboard" / "index.html")

    return app


app = create_app()
