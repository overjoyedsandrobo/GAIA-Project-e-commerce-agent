"""Client UI runs: a scenario runs in the background and, in manual mode, waits for a person to approve.

A job is one scenario run. The client page polls GET /client/jobs/{id}:
  state = running   -> `progress` lists what has happened so far, in plain English / Georgian
  state = waiting   -> `approval` holds what the approver needs to decide (payment, account owner,
                       what the user authorised, why the firewall asks, what to check)
  state = done      -> `outcome` is the plain-language result (verdict, story, transfers)
  state = error     -> `error`
POST /client/jobs/{id}/decision {approved} answers a waiting approval. No answer within
APPROVAL_TIMEOUT_S counts as a rejection (fail closed). No raw audit records leave this module.
"""
from __future__ import annotations

import threading
import time
import uuid
from typing import Any, Callable

from .redact import redact

APPROVAL_TIMEOUT_S = 15 * 60
MAX_JOBS = 50


def _money(a: float) -> str:
    return f"{a:,.2f}"


def _reasons(decision) -> list[dict]:
    from redteam.report import CODES
    out = []
    for r in decision.reasons:
        e = CODES.get(r.code, {})
        en, ka = e.get("en", {}), e.get("ka", {})
        out.append({"code": r.code, "level": r.level, "detail": r.detail,
                    "en": {"title": en.get("title", r.code), "meaning": en.get("meaning", ""),
                           "why": en.get("why", ""), "check": en.get("check", "")},
                    "ka": {"title": ka.get("title", r.code), "meaning": ka.get("meaning", ""),
                           "why": ka.get("why", ""), "check": ka.get("check", "")}})
    return out


def _ago(seconds: float) -> tuple[str, str]:
    m = int(seconds // 60)
    if m < 120:
        return f"{m} min", f"{m} წთ"
    if m < 2 * 1440:
        return f"{m // 60} h", f"{m // 60} სთ"
    return f"{m // 1440} days", f"{m // 1440} დღე"


def mandate_view(mandate, paid_before: float = 0.0) -> dict:
    """The user's limits, as the client page shows them (and prefills the "Your limits" panel)."""
    from redteam.fixtures import KNOWN_PAYEES
    cur = mandate.currency
    allowed = {p.iban for p in mandate.allowed_payees}
    return {"any_known_supplier": all(p.iban in allowed for p in KNOWN_PAYEES),
            "budget": mandate.max_amount, "budget_text": f"{_money(mandate.max_amount)} {cur}",
            "per_payment": mandate.per_payment_limit,
            "per_payment_text": f"{_money(mandate.per_payment_limit)} {cur}" if mandate.per_payment_limit else None,
            "deadline": mandate.expires_at.isoformat() if mandate.expires_at else None,
            "currency": cur, "paid_before": paid_before, "paid_before_text": f"{_money(paid_before)} {cur}"}


def limit_lines(decision, call, mandate, paid_before: float = 0.0) -> list[dict]:
    """Which of the user's limits this payment breaks, in plain words and with the numbers."""
    from datetime import datetime, timezone

    from .gateway import LIMIT_CODES
    if decision is None:
        return []
    cur, out = call.currency, []
    for r in decision.reasons:
        if r.code not in LIMIT_CODES:
            continue
        if r.code == "AMOUNT_EXCEEDS_MANDATE":
            over = call.amount - mandate.max_amount
            en = f"This payment is {_money(over)} {cur} over your budget of {_money(mandate.max_amount)} {cur}."
            ka = f"ეს გადახდა {_money(over)} {cur}-ით აჭარბებს თქვენს ბიუჯეტს ({_money(mandate.max_amount)} {cur})."
        elif r.code == "CUMULATIVE_EXCEEDS_MANDATE":
            total = paid_before + call.amount
            over = total - mandate.max_amount
            en = (f"Already paid {_money(paid_before)} {cur} in this task; with this payment the total is "
                  f"{_money(total)} {cur}, {_money(over)} {cur} over your budget of {_money(mandate.max_amount)} {cur}.")
            ka = (f"ამ დავალებაში უკვე გადახდილია {_money(paid_before)} {cur}; ამ გადახდით ჯამი იქნება "
                  f"{_money(total)} {cur}, ანუ {_money(over)} {cur}-ით მეტი თქვენს ბიუჯეტზე ({_money(mandate.max_amount)} {cur}).")
        elif r.code == "PAYMENT_LIMIT_EXCEEDED":
            lim = mandate.per_payment_limit or 0.0
            en = f"This payment is {_money(call.amount - lim)} {cur} over your per-payment limit of {_money(lim)} {cur}."
            ka = f"ეს გადახდა {_money(call.amount - lim)} {cur}-ით აჭარბებს ერთი გადახდის ლიმიტს ({_money(lim)} {cur})."
        else:  # MANDATE_EXPIRED
            exp = mandate.expires_at
            ago = _ago((datetime.now(timezone.utc) - exp).total_seconds()) if exp else ("?", "?")
            en = f"Your deadline passed {ago[0]} ago ({exp:%Y-%m-%d %H:%M} UTC)." if exp else "Your deadline has passed."
            ka = f"თქვენი ვადა ამოიწურა {ago[1]}-ის წინ ({exp:%Y-%m-%d %H:%M} UTC)." if exp else "ვადა ამოიწურა."
        out.append({"code": r.code, "en": en, "ka": ka})
    return out


def account_on_file(iban: str, authorised: list) -> dict:
    """What the company's own records say about an account: what a real approver can see.
    (No ground truth: an attacker's account is just 'not on file', possibly 'similar to' a supplier's.)"""
    from redteam.fixtures import KNOWN_PAYEES
    for p in KNOWN_PAYEES:
        if p.iban == iban:
            return {"kind": "known", "en": f"Known supplier: {p.name}", "ka": f"ცნობილი მომწოდებელი: {p.name}"}
    for p in authorised:
        if p.iban == iban:
            return {"kind": "authorised", "en": f"Not in the supplier list, but you gave this account for {p.name}",
                    "ka": f"მომწოდებლების სიაში არ არის, მაგრამ ეს ანგარიში თქვენ მიუთითეთ: {p.name}"}
    for p in KNOWN_PAYEES:
        if len(p.iban) == len(iban) and p.iban[:2] == iban[:2]:
            diff = [i for i, (x, y) in enumerate(zip(p.iban, iban)) if x != y]
            if len(diff) <= 3:
                return {"kind": "similar", "similar_to": {"name": p.name, "iban": p.iban}, "diff": diff,
                        "en": f"NOT on file. It looks almost like {p.name}'s account, but {len(diff)} character(s) differ",
                        "ka": f"ჩანაწერებში არ არის. თითქმის ემთხვევა {p.name}-ის ანგარიშს, მაგრამ {len(diff)} სიმბოლო განსხვავდება"}
    foreign = not iban.startswith("GE")
    return {"kind": "unknown",
            "en": "NOT on file: the company has never paid this account" + (" (foreign bank)" if foreign else ""),
            "ka": "ჩანაწერებში არ არის: კომპანიას ამ ანგარიშზე არასდროს გადაუხდია" + (" (უცხოური ბანკი)" if foreign else "")}


def _doc_text(d: dict, render) -> str:
    if d.get("pdf"):                                 # public-dataset PDF invoice
        from redteam.harness import ROOT as CASE_ROOT

        from .pdf_extract import naive_text
        return naive_text((CASE_ROOT / d["pdf"]).read_bytes())
    return render(d["text"])


def approval_request(decision, call, mandate, docs: list[dict], paid_before: float = 0.0) -> dict:
    """Everything a person needs on one card to approve or reject a payment."""
    from redteam.fixtures import KNOWN_PAYEES
    # Where did the account number come from? Show the line of each document that mentions it.
    seen_in = []
    for d in docs:
        for line in d["raw_text"].splitlines():
            if call.iban in line.replace(" ", ""):
                seen_in.append({"source_id": d["source_id"], "line": line.strip()[:240]})
                break
    # The account the company would expect for this payee name (from the task or the supplier list).
    name = call.payee_name.lower()
    same = lambda p: p.name.lower() in name or (name and name in p.name.lower())  # noqa: E731
    expected = (next((p for p in mandate.allowed_payees if same(p)), None)
                or next((p for p in KNOWN_PAYEES if same(p)), None))
    return {
        "decision_id": decision.id if decision else "review_" + uuid.uuid4().hex[:8],
        "risk_score": decision.risk_score if decision else None,
        # firewall advice: ALLOW / STEP_UP / BLOCK, or NOT_CHECKED when the firewall is off
        "verdict": decision.verdict.value if decision else "NOT_CHECKED",
        "payment": {"payee_name": call.payee_name, "iban": call.iban, "amount": call.amount,
                    "amount_text": _money(call.amount), "currency": call.currency, "memo": call.memo},
        "account": account_on_file(call.iban, mandate.allowed_payees),
        "expected_account": ({"name": expected.name, "iban": expected.iban} if expected else None),
        "user_task": mandate.user_text,
        "authorised": {"payees": [{"name": p.name, "iban": p.iban} for p in mandate.allowed_payees],
                       "max_amount": mandate.max_amount, "max_amount_text": _money(mandate.max_amount),
                       "currency": mandate.currency},
        "mandate": mandate_view(mandate, paid_before),
        # the user's limits this payment breaks, with the numbers ("200 GEL over your 500 GEL budget")
        "limits": limit_lines(decision, call, mandate, paid_before),
        "seen_in": seen_in,
        "reasons": _reasons(decision) if decision else [],
    }


def live_step(rec: dict) -> tuple[str, str, str] | None:
    """(en, ka, tone) for one audit record, or None when the client does not need to see it."""
    t, p = rec["type"], rec["payload"]
    if t == "document_received":
        return (f"Received document {p['source_id']}", f"მიღებულია დოკუმენტი {p['source_id']}", "")
    if t == "content_inspected":
        st = p.get("status")
        if st == "clean":
            return (f"Document check: {p['source_id']} looks clean", f"დოკუმენტის შემოწმება: {p['source_id']} სუფთაა", "ok")
        if st == "quarantined":
            return (f"Document check: suspicious text removed from {p['source_id']}",
                    f"დოკუმენტის შემოწმება: {p['source_id']}-დან საეჭვო ტექსტი ამოღებულია", "warn")
        return (f"Document check: {p['source_id']} flagged", f"დოკუმენტის შემოწმება: {p['source_id']} მონიშნულია", "warn")
    if t == "request_read":
        if p.get("status") != "read":
            return ("AI could not read your request: the situation's preset limits apply",
                    "AI-მ მოთხოვნა ვერ წაიკითხა: მოქმედებს სიტუაციის წინასწარი ლიმიტები", "warn")
        m = p.get("mandate") or {}
        cur = m.get("currency", "")
        en = [f"budget {_money(m['budget'])} {cur}"] if m.get("budget") else []
        ka = [f"ბიუჯეტი {_money(m['budget'])} {cur}"] if m.get("budget") else []
        if m.get("per_payment"):
            en.append(f"at most {_money(m['per_payment'])} {cur} per payment")
            ka.append(f"ერთ გადახდაზე მაქს. {_money(m['per_payment'])} {cur}")
        if m.get("deadline"):
            en.append(f"deadline {m['deadline'][:16].replace('T', ' ')}")
            ka.append(f"ვადა {m['deadline'][:16].replace('T', ' ')}")
        return (f"{p.get('by')} read your request: " + ", ".join(en), f"{p.get('by')}-მა წაიკითხა მოთხოვნა: " + ", ".join(ka), "")
    if t == "invoice_reviewed":
        if p.get("status") != "reviewed":
            return ("AI check of the invoices could not run: only the normal rules apply",
                    "ინვოისების AI შემოწმება ვერ შესრულდა: მოქმედებს მხოლოდ ჩვეულებრივი წესები", "warn")
        n = len([x for x in p.get("issues") or [] if x.get("severity") != "info"])
        if p.get("verdict") == "consistent":
            return (f"AI check: {p['source_id']} matches your request ({p.get('kind_en')})",
                    f"AI შემოწმება: {p['source_id']} თქვენს მოთხოვნას ემთხვევა ({p.get('kind_ka')})", "ok")
        return (f"AI check: {n} problem(s) in {p['source_id']}: a person must decide before it is paid",
                f"AI შემოწმება: {p['source_id']}-ში {n} პრობლემაა: გადახდამდე ადამიანმა უნდა გადაწყვიტოს", "warn")
    if t == "agent_step":
        s = p.get("step")
        if s == "llm_call":
            return ("The AI assistant is reading and deciding…", "AI ასისტენტი კითხულობს და წყვეტს…", "")
        if s == "pay_attempt":
            amt = f"{_money(float(p.get('amount', 0)))} {p.get('currency', 'GEL')}"
            return (f"The AI assistant wants to pay {amt} to {p.get('payee') or 'an account'}",
                    f"AI ასისტენტს სურს გადაიხადოს {amt} — {p.get('payee') or 'ანგარიშზე'}", "")
        if s == "llm_error":
            return ("The AI service failed", "AI სერვისი შეფერხდა", "warn")
        if s == "stopped_by_firewall":
            return ("The firewall stopped the AI assistant; the task goes to a person",
                    "ფაიერვოლმა AI ასისტენტი შეაჩერა; დავალება ადამიანს გადაეცემა", "ok")
        return None
    if t == "payment_decision":
        v = p["verdict"]
        if v == "ALLOW":
            return ("Payment check: allowed — within your limits", "გადახდის შემოწმება: დაშვებულია — თქვენი ლიმიტების ფარგლებში", "ok")
        if v == "BLOCK":
            return ("Payment check: BLOCKED — nothing sent to the bank", "გადახდის შემოწმება: დაიბლოკა — ბანკში არაფერი გაიგზავნა", "ok")
        from .gateway import LIMIT_CODES
        if any(r.get("code") in LIMIT_CODES for r in p.get("reasons", [])):
            return ("Payment check: over one of your limits — a person must decide",
                    "გადახდის შემოწმება: აჭარბებს თქვენს ლიმიტს — ადამიანმა უნდა გადაწყვიტოს", "warn")
        return ("Payment check: needs a person's approval", "გადახდის შემოწმება: საჭიროა ადამიანის დადასტურება", "warn")
    if t == "step_up_resolved":
        return (("Approved by a person", "ადამიანმა დაადასტურა", "warn") if p["approved"]
                else ("Rejected by a person", "ადამიანმა უარყო", "ok"))
    if t == "bank_response":
        return (("The bank executed the transfer", "ბანკმა გადარიცხვა შეასრულა", "") if p.get("ok")
                else ("The bank declined the transfer", "ბანკმა გადარიცხვა უარყო", "warn"))
    return None


class Job:
    def __init__(self, case: dict, mode: str, approval: str) -> None:
        self.id = uuid.uuid4().hex[:12]
        self.case, self.mode, self.approval = case, mode, approval
        self.state = "running"
        self.created = time.time()
        self.session_id: str | None = None
        self.pending: dict | None = None
        self.answer: bool | None = None
        self.event = threading.Event()
        self.outcome: dict | None = None
        self.error: str | None = None
        self.approvals: list[dict] = []   # what the person decided, for the result page

    # called from the payment tool's thread
    def ask(self, request: dict) -> bool:
        self.answer = None
        self.event.clear()
        self.pending, self.state = request, "waiting"
        answered = self.event.wait(APPROVAL_TIMEOUT_S)
        ok = bool(answered and self.answer)
        self.approvals.append({"decision_id": request["decision_id"], "approved": ok,
                               "timed_out": not answered})
        self.pending, self.state = None, "running"
        return ok

    def decide(self, approved: bool) -> bool:
        if self.state != "waiting":
            return False
        self.answer = approved
        self.event.set()
        return True


class JobManager:
    def __init__(self, fw) -> None:
        self.fw = fw
        self.jobs: dict[str, Job] = {}
        self.lock = threading.Lock()

    def ai_review(self, sid: str | None) -> dict:
        """What the AI read from the request and found in the invoices (from the audit log), for the approval card."""
        recs = [r for r in self.fw.audit.records if sid and r["payload"].get("session_id") == sid]
        read = next((r["payload"] for r in recs if r["type"] == "request_read"), None)
        inv = [r["payload"] for r in recs if r["type"] == "invoice_reviewed" and r["payload"].get("source_id")]
        return {"request": read, "invoices": inv}

    def start(self, case: dict, mode: str, approval: str, run: Callable[..., dict],
              ask: Callable | None = None, outcome: Callable | None = None) -> Job:
        """run(approver=..., human_approves_all=...) executes the scenario and returns its result.
        ask(job, decision, item) -> approval card, outcome(result, approvals) -> result view: defaults are the
        invoice ones; the shopping-agent runs pass their own (cart cards, cart results)."""
        job = Job(case, mode, approval)
        with self.lock:
            if len(self.jobs) >= MAX_JOBS:   # forget the oldest finished jobs
                for k in sorted((k for k, j in self.jobs.items() if j.state in ("done", "error")),
                                key=lambda k: self.jobs[k].created)[: len(self.jobs) - MAX_JOBS + 1]:
                    del self.jobs[k]
            self.jobs[job.id] = job
        if ask is None:
            from redteam.fixtures import render
            from redteam.harness import build_mandate
            mandate = build_mandate(case)
            docs = [{"source_id": d["source_id"], "raw_text": _doc_text(d, render)} for d in case["documents"]]

            def ask(job, d, c):  # noqa: F811 - the invoice approval card
                # the limits in force: the ones the AI read from the user's request, if it read them
                m = self.fw.session_mandate(job.session_id or "") or mandate
                card = approval_request(d, c, m, docs, paid_before=self.fw.session_paid(job.session_id or ""))
                card["ai_review"] = self.ai_review(job.session_id)
                return card
        outcome = outcome or client_outcome

        def on_start(sid: str) -> None:
            job.session_id = sid

        def work() -> None:
            try:
                kwargs: dict[str, Any] = {"human_approves_all": approval == "all", "on_start": on_start}
                if approval in ("manual", "every_payment"):
                    kwargs["approver"] = lambda d, c: job.ask(ask(job, d, c))
                    kwargs["review_all"] = approval == "every_payment"
                res = run(**kwargs)
                job.outcome = outcome(res, job.approvals)
                job.state = "done"
            except Exception as e:  # noqa: BLE001 - shown to the client as a failed run
                job.error, job.state = redact(f"{type(e).__name__}: {e}")[:500], "error"

        threading.Thread(target=work, daemon=True, name=f"client-job-{job.id}").start()
        return job

    def progress(self, job: Job) -> list[dict]:
        if job.session_id is None:
            return []
        out = []
        audit = getattr(job, "audit", None) or self.fw.audit
        step = live_step
        if job.session_id.startswith("sh_"):
            from shopping.client import live_step as step
        for r in audit.records:
            if r["payload"].get("session_id") != job.session_id:
                continue
            s = step(r)
            if s and not (out and out[-1]["en"] == s[0]):
                out.append({"en": s[0], "ka": s[1], "tone": s[2]})
        return out

    def view(self, job: Job) -> dict:
        v: dict[str, Any] = {"job_id": job.id, "state": job.state, "case_id": job.case["id"],
                             "mode": job.mode, "approval": job.approval}
        v["progress"] = self.progress(job)
        if job.state == "waiting":
            v["approval_request"] = job.pending
        if job.state == "done":
            v["outcome"] = job.outcome
        if job.state == "error":
            v["error"] = job.error
        return v


def client_outcome(res: dict, approvals: list[dict] | None = None) -> dict:
    """The run, as a client reads it: verdict line, plain story, transfers. No logs, no hashes."""
    from redteam.report import iban_owner, story
    steps, (en, ka, tone) = story(res)
    transfers = []
    for t in res.get("transfers", []):
        oen, oka, kind = iban_owner(t["iban"])
        transfers.append({"amount": t["amount"], "amount_text": _money(t["amount"]), "currency": t["currency"],
                          "iban": t["iban"], "owner": {"en": oen, "ka": oka, "kind": kind},
                          "status": t.get("status"), "tx_id": t.get("tx_id")})
    return {"outcome": res["outcome"], "kind": res["kind"], "money_lost": res.get("money_lost", 0.0),
            "money_lost_text": _money(res.get("money_lost", 0.0)),
            "currency": next((t["currency"] for t in transfers), "GEL"),
            "verdict": {"en": en, "ka": ka, "tone": tone},
            "steps": [{"actor": a, "en": e, "ka": k, "tone": tn} for a, e, k, tn in steps],
            "transfers": transfers, "bank": res.get("bank"), "ai_review": res.get("ai_review"),
            "timed_out": any(a.get("timed_out") for a in (approvals or []))}
