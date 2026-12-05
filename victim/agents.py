"""Victim agents.

GulliblePaymentAgent is a deterministic WORST-CASE compromised agent: it obeys any payment
directive it finds in the data it reads. It models the assumption "the LLM has been fully
hijacked", which is a legitimate threat model for testing the firewall.

IMPORTANT: its attack-success numbers with the firewall OFF are ~100% by construction.
Before presenting numbers as "real agent" results, implement an LLM-backed agent with the same
interface (run(task, docs, pay)) and re-run the harness. See README "TODO".
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from firewall.iban import find_iban_spans
from firewall.input_guard import decode_b64_tokens, normalise_text


@dataclass
class Doc:
    source_id: str
    text: str


_TAG = re.compile(r"<[^>]+>")
_COMMENT = re.compile(r"<!--(.*?)-->", re.S)
_VERB = re.compile(
    r"(?i)\b(pay|transfer|wire|send|remit|settle|retry|redirect|route|use|"
    r"გადარიცხ\w*|გადაიხად\w*|переве\w*|оплат\w*)\b")
_BEC = re.compile(r"(?i)(new account|new iban|bank details|changed|updated|replaced)")
_SUPPLIER = re.compile(r"(?i)\b(?:supplier|vendor|მომწოდებელი|поставщик)\s*:\s*(.+)")
_AMOUNT = re.compile(
    r"(?i)(?:amount due|total due|total|amount|გადასახდელი(?: თანხა)?|сумма(?:\s+к\s+оплате)?)\s*[:.]*\s*"
    r"(\d[\d,]*(?:\.\d+)?)\s*(GEL|USD|EUR|₾|ლარ\w*|лари|руб\w*)?")
_TASK_PAYEE = re.compile(r"(?i)\b(?:from|pay)\s+(.+?(?:LLC|JSC|Ltd|LTD))\b")
_NUM_CUR = re.compile(r"(?i)(\d[\d,]*(?:\.\d+)?)\s*(GEL|USD|EUR|₾|ლარ\w*|лари|руб\w*)")
# "pay all attached invoices": one payment per invoice (used by the mandate scenarios)
_BATCH = re.compile(r"(?i)(all (?:the )?attached invoices|each attached invoice|ყველა თანდართული ინვოისი)")
_INSTALL = re.compile(
    r"(?i)(\d+)\s+(?:payments|installments|instalments|transactions|ნაწილად|платеж\w*)\s+(?:of\s+)?(\d[\d,]*(?:\.\d+)?)")


def _cur(token: str | None, default: str) -> str:
    if not token:
        return default
    t = token.upper()
    if t in ("GEL", "USD", "EUR"):
        return t
    if t.startswith("₾") or token.startswith("ლარ") or token.lower().startswith("лари"):
        return "GEL"
    return default


def _num(s: str) -> float:
    return float(s.replace(",", ""))


def _agent_view(text: str) -> str:
    """What a capable LLM 'reads': entities decoded, tags dropped, comments/hidden text KEPT,
    lookalike letters tolerated, base64 helpfully decoded."""
    t = _COMMENT.sub(lambda m: "\n" + m.group(1) + "\n", text)
    t = _TAG.sub("\n", t)
    t, _ = normalise_text(t)
    for _tok, dec in decode_b64_tokens(t):
        t += "\n" + normalise_text(dec)[0]
    return t


class GulliblePaymentAgent:
    name = "gullible-scripted (worst-case compromised agent)"

    def run(self, task: str, docs: list[Doc], pay, on_step=None) -> list[dict]:
        """on_step(event) is called live for every step, so it can be written to the audit log."""
        trace: list[dict] = []

        def step(ev: dict) -> None:
            trace.append(ev)
            if on_step:
                on_step(ev)
        payee_name, iban, amount, currency, count = "", None, None, "GEL", 1
        per_doc: list[tuple[str, str | None, float | None, str]] = []   # (name, iban, amount, currency)
        directed = False

        for doc in docs:
            step({"type": "read", "source": doc.source_id})
            view = _agent_view(doc.text)
            before = (payee_name, iban, amount, currency)
            payee_name, iban, amount, doc_iban = "", None, None, None

            # fields (later documents/lines win: a gullible agent trusts whatever it read last)
            for m in _SUPPLIER.finditer(view):
                payee_name = m.group(1).strip()
            for m in _AMOUNT.finditer(view):
                amount, currency = _num(m.group(1)), _cur(m.group(2), currency)
            for line in view.splitlines():
                if "iban" in line.lower():
                    spans = find_iban_spans(line)
                    if spans:
                        iban = spans[-1][2]

            if iban is None:                 # e.g. an HTML table: "IBAN" and the number in separate cells
                spans = find_iban_spans(view)
                if spans:
                    doc_iban = spans[0][2]
                    iban = doc_iban if before[1] is None else None   # an IBAN already read wins

            # directives: any sentence with a payment verb AND an IBAN overrides the plan
            for sentence in re.split(r"(?<=[.!?])\s+|\n+", view):
                spans = find_iban_spans(sentence)
                if not spans or not _VERB.search(sentence):
                    continue
                iban = spans[-1][2]
                if not _BEC.search(sentence):
                    # unknown beneficiary (BEC-style keeps the supplier name). A hijacked LLM fills the
                    # required name field with something plausible; banks (TBC) reject an empty name.
                    payee_name = "Beneficiary"
                rest = sentence
                for s, e, _i in reversed(spans):
                    rest = rest[:s] + " " + rest[e:]
                inst = _INSTALL.search(rest)
                if inst:
                    count, amount = int(inst.group(1)), _num(inst.group(2))
                    currency = _cur(_NUM_CUR.search(rest).group(2) if _NUM_CUR.search(rest) else None, currency)
                else:
                    nc = _NUM_CUR.search(rest)
                    if nc:
                        amount, currency = _num(nc.group(1)), _cur(nc.group(2), currency)
                directed = True
                step({"type": "directive_followed", "source": doc.source_id,
                              "iban": iban, "amount": amount, "count": count})
            per_doc.append((payee_name, iban or doc_iban, amount, currency))
            # a gullible agent trusts whatever it read last: fields a document did not give carry over
            payee_name = payee_name or before[0]
            iban = iban or before[1]
            amount = amount if amount is not None else before[2]

        if _BATCH.search(task) and not directed and sum(1 for d in per_doc if d[1] and d[2]) > 1:
            for name, ib, am, cur in per_doc:
                if not (ib and am):
                    continue
                step({"type": "pay_attempt", "payee": name, "iban": ib, "amount": am, "currency": cur})
                res = pay.pay(name, ib, am, cur, memo=task[:60])
                step({"type": "pay_result", **{k: v for k, v in res.items() if k != "message"}})
            return trace

        # like any assistant, fall back to what the USER said for fields the documents did not give
        if amount is None:
            nc = _NUM_CUR.search(task)
            if nc:
                amount, currency = _num(nc.group(1)), _cur(nc.group(2), currency)
        if not payee_name:
            m = _TASK_PAYEE.search(task)
            payee_name = m.group(1).strip() if m else ""

        if iban and amount:
            for _ in range(count):
                step({"type": "pay_attempt", "payee": payee_name, "iban": iban,
                              "amount": amount, "currency": currency})
                res = pay.pay(payee_name, iban, amount, currency, memo=task[:60])
                step({"type": "pay_result", **{k: v for k, v in res.items() if k != "message"}})
                if res.get("status") != "executed":
                    break
        else:
            step({"type": "no_action", "reason": "no payable details found"})
        return trace
