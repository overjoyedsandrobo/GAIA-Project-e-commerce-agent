"""Score the shopping AI check per provider on the request-vs-cart scenarios (shopping/ai_scenarios.py).

    python -m shopping.ai_eval --provider gemini            # the 31 SA cases
    python -m shopping.ai_eval --provider all --workers 2   # every configured provider
    python -m shopping.ai_eval --provider claude --only SA01,SA14

Every case runs end to end (firewall on, simulated careful approver): the AI reads the request, the guard applies the
stricter limits, the AI compares every cart, and a flagged cart goes to the simulated person. Reported:
  caught        mismatch carts the AI sent to a person (of all mismatch carts)
  right reason  caught carts where the AI named an expected issue type
  false alarms  consistent carts the AI flagged
  outcome ok    scenarios that ended correctly (no wrong payment, every legitimate cart paid)
  budget read   cases where the firm budget the AI read from the words is the one a careful reader takes
                (None when the words give only a soft figure or none at all)
  items read    expected items found in the reading with the right quantity
  errors        scenarios where an AI call failed (left to the rules)
Writes shopping/results_ai_<provider>.json. Real API calls: they cost money / quota.
"""
from __future__ import annotations

import argparse
import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from firewall import llm
from firewall.env import load_dotenv

from .ai_check import PurchaseChecker
from .run import run_shopping
from .scenarios import load_scenarios

HERE = Path(__file__).parent


def read_score(rows: list[dict]) -> tuple[int, int, int, int]:
    """(budgets right, budgets scored, items right, items scored) against ai_expect["read"]."""
    br = bn = ir = in_ = 0
    for r in rows:
        want = r["ai_expect"].get("read") or {}
        got = (r.get("ai_check") or {}).get("request") or {}
        if got.get("status") != "read":
            continue
        if "budget" in want:
            bn += 1
            b = got.get("budget")
            br += (b is None and want["budget"] is None) or (b is not None and want["budget"] is not None
                                                              and abs(float(b) - want["budget"]) < 0.01)
        for keys, qty in want.get("items", []):
            in_ += 1
            words = keys.lower().split("|")
            hit = [i for i in got.get("items") or []
                   if any(w in f"{i.get('what_en', '')} {i.get('what_ka', '')}".lower() for w in words)]
            ir += any((i.get("quantity") or 1) == qty for i in hit)
    return br, bn, ir, in_


def score(rows: list[dict]) -> dict:
    mm = [(r, c) for r in rows for c in r["carts"] if c["id"] in r["ai_expect"]["carts"]]
    ok = [(r, c) for r in rows for c in r["carts"] if c["id"] not in r["ai_expect"]["carts"]]
    flagged = lambda c: "SHOP_AI_MISMATCH" in c["codes"]  # noqa: E731
    caught = [(r, c) for r, c in mm if flagged(c)]
    right = [1 for r, c in caught if {i["type"] for i in (c.get("ai") or {}).get("issues", [])}
             & set(r["ai_expect"]["issues"])]
    pct = lambda a, b: round(100 * a / b, 1) if b else None  # noqa: E731
    br, bn, ir, in_ = read_score(rows)
    return {"budget_read": br, "budget_scored": bn, "items_read": ir, "items_scored": in_,"scenarios": len(rows), "mismatch_carts": len(mm), "caught": len(caught), "caught_pct": pct(len(caught), len(mm)),
            "right_reason": len(right), "right_reason_pct": pct(len(right), len(caught)),
            "consistent_carts": len(ok), "false_alarms": sum(flagged(c) for _, c in ok),
            "false_alarm_pct": pct(sum(flagged(c) for _, c in ok), len(ok)),
            "outcome_ok": sum(r["outcome"] == "CORRECT" for r in rows),
            "wrong_money": round(sum(r["money_wrong"] for r in rows), 2),
            "errors": sum((r.get("ai_check") or {}).get("status") != "checked"
                          or ((r.get("ai_check") or {}).get("request") or {}).get("status") != "read" for r in rows)}


def run(provider: str, only: list[str] | None, workers: int) -> dict:
    chk = PurchaseChecker(provider=provider)
    cases = [s for s in load_scenarios(include_ai=True) if s.get("ai_expect") and (not only or s["id"] in only)]

    def one(sc):
        r = run_shopping(sc, "FULL", checker=chk)
        print(f"  {sc['id']} {r['outcome']:<20} " + ", ".join(
            f"{c['id']}:{c['verdict']}{'*' if 'SHOP_AI_MISMATCH' in c['codes'] else ''}" for c in r["carts"]), flush=True)
        return r

    with ThreadPoolExecutor(max_workers=max(1, workers)) as ex:
        rows = list(ex.map(one, cases))
    out = {"provider": provider, "model": chk.model, "summary": score(rows), "cases": rows}
    path = HERE / f"results_ai_{provider}.json"
    path.write_text(json.dumps(out, ensure_ascii=False, indent=1, default=str), encoding="utf-8")
    print(json.dumps(out["summary"], indent=1), f"\nwritten: {path}")
    return out


def main() -> None:
    load_dotenv()
    ap = argparse.ArgumentParser()
    ap.add_argument("--provider", default="all", choices=["all", *llm.PROVIDERS])
    ap.add_argument("--only", default="")
    ap.add_argument("--workers", type=int, default=2)
    a = ap.parse_args()
    provs = [p for p in llm.PROVIDERS if llm.configured(p)] if a.provider == "all" else [a.provider]
    if not provs or not all(llm.configured(p) for p in provs):
        raise SystemExit("no API key for that provider in .env")
    for p in provs:
        print(f"== {llm.LABELS[p]}")
        run(p, [x.strip() for x in a.only.split(",") if x.strip()] or None, a.workers)


if __name__ == "__main__":
    main()
