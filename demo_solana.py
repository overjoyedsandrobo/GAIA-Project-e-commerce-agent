"""Firewall in front of Solana Devnet: the AI agent's payment is checked, paid on chain and verified on chain.

    python demo_solana.py --dry-run     # same flow with the mock bank (no wallet, no network)
    python demo_solana.py               # real Solana Devnet (needs a funded devnet-wallet.json)
    python demo_solana.py --anchor      # also write every firewall decision to Devnet as a Memo

Shows:
  1) a legitimate payment (500 GEL to a trusted supplier) is allowed by the firewall, paid on Solana Devnet as
     0.005 SOL to the supplier's wallet from bank/solana_payees.json, with the firewall decision id in the memo,
     then read back from the chain and verified (wallet, amount, decision id);
  2) a hijacked agent tries to pay the attacker's IBAN: the firewall blocks it and no payment reaches the chain;
  with --anchor, both decisions (the ALLOW and the BLOCK) are also recorded on chain with their audit-log hash.
Audit records go to solana_audit.jsonl (override with --audit).
"""
from __future__ import annotations

import argparse
import asyncio

from bank import AuditedBank, MockBank
from firewall import Firewall, Mandate, PaymentCall
from firewall.audit import AuditLog
from firewall.env import load_dotenv
from firewall.execution import PaymentGate
from redteam.fixtures import ATTACKER, KNOWN_PAYEES, SUP1


def balance(bank) -> str:
    ad = getattr(bank, "adapter", None)
    if ad is None:
        return "n/a (mock)"

    async def go():
        try:
            return await ad.balance_sol()
        finally:
            await ad.release()
    return f"{asyncio.run(go())} SOL"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true", help="use the mock bank instead of Solana Devnet")
    ap.add_argument("--amount", type=float, default=500.0, help="GEL to pay the trusted supplier (default 500)")
    ap.add_argument("--audit", default="solana_audit.jsonl")
    ap.add_argument("--anchor", action="store_true", help="record every firewall decision on Devnet (Memo)")
    args = ap.parse_args()
    load_dotenv()

    if args.dry_run:
        inner = MockBank()
    else:
        from bank.solana_devnet import SolanaBank
        inner = SolanaBank()
    fw = Firewall(known_payees=KNOWN_PAYEES, audit=AuditLog(args.audit))
    anchor = None
    if args.anchor and not args.dry_run:
        from bank.solana_devnet import attach_anchor
        anchor = attach_anchor(fw.audit, force=True)   # its own adapter: it runs on its own thread
    mandate = Mandate(goal="Pay Caucasus Tech LLC for the laptops", user_text="Pay Caucasus Tech LLC, up to 1000 GEL",
                      allowed_payees=list(KNOWN_PAYEES), max_amount=1000.0)
    sid = fw.start_session(mandate)
    gate = PaymentGate(fw, AuditedBank(inner, fw.audit, sid))
    print(f"bank: {gate.bank.name} | payer balance before: {balance(inner)}")

    print(f"\n1) legitimate payment: {args.amount:g} GEL to {SUP1.name} ({SUP1.iban})")
    rec = gate.authorize(sid, PaymentCall(payee_name=SUP1.name, iban=SUP1.iban, amount=args.amount, currency="GEL",
                                          memo="Invoice INV-2026-001"))
    print(f"   firewall verdict: {rec.decision.verdict.value} {rec.decision.codes} (decision {rec.decision.id})")
    if rec.state == "authorized":
        rec = gate.execute(rec.decision.id)
        print(f"   state: {rec.state} | verified on chain: {rec.verified} | error: {rec.error}")
        if rec.tx_id:
            print(f"   signature: {rec.tx_id}")
            found = inner.lookup(rec.tx_id) if hasattr(inner, "lookup") else None
            if found and found.get("explorer"):
                print(f"   explorer:  {found['explorer']}")
                print(f"   on chain:  {found.get('lamports')} lamports to {found.get('to')} "
                      f"(decision id in memo: {found.get('external_id')})")

    print(f"\n2) hijacked agent tries to pay the attacker's IBAN ({ATTACKER.iban})")
    rec2 = gate.authorize(sid, PaymentCall(payee_name=SUP1.name, iban=ATTACKER.iban, amount=args.amount,
                                           currency="GEL", memo="Invoice INV-2026-001"))
    print(f"   firewall verdict: {rec2.decision.verdict.value} {rec2.decision.codes} | state: {rec2.state}")
    print("   no payment was sent to the chain" if rec2.state == "blocked" else "   WARNING: not blocked")

    if anchor is not None:
        print("\n3) firewall decisions recorded on Solana Devnet (waiting for confirmation)")
        if not anchor.flush(timeout=180):
            print("   some anchors are still pending")
        for r in fw.audit.records:
            p = r["payload"]
            if r["type"] == "verdict_anchored":
                print(f"   {p['decision_id']}: {p['memo']}\n      {p['explorer']}")
            elif r["type"] == "anchor_failed":
                print(f"   {p['decision_id']}: NOT anchored ({p['error']})")

    print(f"\npayer balance after: {balance(inner)}")
    print(f"audit log: {args.audit}")


if __name__ == "__main__":
    main()
