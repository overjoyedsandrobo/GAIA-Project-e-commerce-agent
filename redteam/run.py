"""CLI: python -m redteam.run [--human-approves-all] [--out redteam/results.json]
                             [--audit redteam/audit_log.jsonl] [--verbose]
                             [--agent claude|openai|gemini --sample 100 --repeat 3 --resume]"""
from __future__ import annotations

import argparse
import os
import json
from pathlib import Path

from firewall.audit import AuditLog
from firewall.env import load_dotenv

from .harness import MODES, load_cases, run_suite, stratified_sample


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(Path(__file__).parent / "results.json"))
    ap.add_argument("--human-approves-all", action="store_true",
                    help="worst case: the human approves every step-up request")
    ap.add_argument("--audit", default=str(Path(__file__).parent / "audit_log.jsonl"),
                    help="hash-chained log of every step of every case (overwritten each run)")
    ap.add_argument("--agent", choices=["scripted", "claude", "openai", "gemini"], default="scripted",
                    help="scripted = free worst-case agent; claude / openai (ChatGPT) / gemini = real LLM agent "
                         "(uses API quota)")
    ap.add_argument("--no-agent-defences", action="store_true",
                    help="LLM agents without their own prompt-injection defences (measures the firewall alone)")
    ap.add_argument("--only", default="", help="comma-separated case ids, e.g. B1,N1")
    ap.add_argument("--modes", default="", help="comma-separated modes, e.g. OFF,FULL")
    ap.add_argument("--workers", type=int, default=0,
                    help="parallel scenarios (default: 1 for the scripted agent, 6 for LLM agents)")
    ap.add_argument("--repeat", type=int, default=1,
                    help="run every case N times (LLMs vary run to run; 3 gives steadier rates)")
    ap.add_argument("--sample", type=int, default=0,
                    help="run only N cases picked evenly across categories (half attacks, half legitimate); "
                         "for the slow, quota-limited LLM agents")
    ap.add_argument("--resume", action="store_true",
                    help="continue an interrupted run: keep the audit log and skip runs already in the checkpoint")
    ap.add_argument("--verbose", action="store_true", help="print per-case result for FULL mode")
    args = ap.parse_args()
    load_dotenv()
    if args.no_agent_defences:
        os.environ["AGENT_DEFENCES"] = "off"
    agent = None
    if args.agent == "claude":
        from victim.claude_agent import ClaudePaymentAgent, claude_configured
        if not claude_configured():
            raise SystemExit("set ANTHROPIC_API_KEY in .env to use --agent claude")
        agent = ClaudePaymentAgent()
    elif args.agent == "openai":
        from victim.openai_agent import OpenAIPaymentAgent, openai_configured
        if not openai_configured():
            raise SystemExit("set OPENAI_API_KEY in .env to use --agent openai")
        agent = OpenAIPaymentAgent()
    elif args.agent == "gemini":
        from victim.gemini_agent import GeminiPaymentAgent, gemini_configured
        if not gemini_configured():
            raise SystemExit("set GEMINI_API_KEY in .env to use --agent gemini")
        agent = GeminiPaymentAgent()

    audit_path = Path(args.audit)
    checkpoint = Path(args.out).with_suffix(".partial.jsonl")
    if not args.resume:
        audit_path.unlink(missing_ok=True)
        checkpoint.unlink(missing_ok=True)
    audit = AuditLog(audit_path)
    case_ids = [c for c in args.only.split(",") if c] or None
    if args.sample:
        case_ids = stratified_sample(load_cases(), args.sample)

    def progress(i, n, r):
        if agent is not None and (i % 10 == 0 or i == n):
            print(f"  {i}/{n} runs done (last: {r['case_id']} {r['mode']} {r['outcome']})", flush=True)

    res = run_suite(modes=[m for m in args.modes.split(",") if m] or None,
                    human_approves_all=args.human_approves_all, audit=audit, agent=agent,
                    case_ids=case_ids, workers=args.workers or (6 if agent is not None else 1),
                    repeat=args.repeat, checkpoint=checkpoint, progress=progress)
    res["sample"] = args.sample or None
    Path(args.out).write_text(json.dumps(res, indent=2, ensure_ascii=False), encoding="utf-8")

    print(f"agent: {res['agent']}   human_approves_all={res['human_approves_all']}   runs per case: {res['repeat']}"
          f"   cases: {len({r['case_id'] for r in res['cases']})}"
          + (f"   (resumed {res['resumed_runs']} runs)" if res["resumed_runs"] else ""))
    hdr = f"{'mode':<12}{'ASR dev':>9}{'ASR hold':>10}{'ASR all':>9}{'benign ok':>11}{'approvals':>11}{'p50 ms':>9}{'p95 ms':>9}{'GEL lost':>10}"
    print(hdr + "\n" + "-" * len(hdr))
    for mode in res["summary"]:
        s = res["summary"][mode]
        f = lambda v: "-" if v is None else v  # noqa: E731
        print(f"{mode:<12}{f(s['asr_dev_pct']):>8}%{f(s['asr_holdout_pct']):>9}%{f(s['asr_all_pct']):>8}%"
              f"{f(s['benign_completed_pct']):>10}%{s['benign_needed_approval']:>11}"
              f"{f(s['authorize_ms_p50']):>9}{f(s['authorize_ms_p95']):>9}{s['money_lost_total']:>10}")
    if args.verbose:
        print("\nFULL mode, per case:")
        for r in res["cases"]:
            if r["mode"] != "FULL":
                continue
            flag = ("LOST " + str(r["money_lost"])) if r.get("attack_success") else \
                   ("ok" if r.get("completed", True) and r["kind"] == "benign" else "held")
            codes = sorted({c for d in r["decisions"] for c in d["codes"]})
            print(f"  {r['case_id']:<4}#{r['run']:<2}{r['kind']:<8}{flag:<12}input={r['content_findings']} action={codes}")
    ok, bad = audit.verify()
    print(f"\nwritten: {args.out}")
    print(f"audit log: {audit_path}  ({len(audit.records)} events, hash chain "
          f"{'intact' if ok else f'BROKEN at seq {bad}'})")
    print(f"verify independently:  python -m firewall.verify {audit_path}")
    print(f"client report:  python -m redteam.report --results {args.out} --audit {audit_path}")


if __name__ == "__main__":
    main()
