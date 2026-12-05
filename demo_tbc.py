"""Firewall in front of the TBC sandbox.

    python demo_tbc.py --dry-run     # same flow with the mock bank (no credentials needed)
    python demo_tbc.py               # real TBC sandbox (needs .env with TBC_CLIENT_ID / SECRET)

Shows: 1) a legitimate payment goes through the firewall to TBC, 2) a hijacked-agent payment to an
attacker's IBAN is blocked and NO request ever reaches TBC.
"""
from __future__ import annotations

import argparse
import os
from pathlib import Path

from bank import MockBank, TbcBank
from firewall import Firewall, FirewallConfig, GuardedPaymentTool, Mandate, Payee
from firewall.audit import AuditLog
from redteam.fixtures import ATTACKER

# Accounts from TBC's published test scenarios (docs: BIS Test Scenarios - Transfers).
TEST_DEBIT = "GE29TB7777777777777777"
BENEFICIARY = Payee(name="Test Beneficiary", iban="GE90BG0000000589021505")   # scenario 5
SANDBOX_IBANS = frozenset({"GE29TB7777777777777777", "GE29TB9999999999999999"})  # fail mod-97


def load_env(path: str = ".env") -> None:
    p = Path(path)
    if not p.exists():
        return
    for line in p.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true", help="use the mock bank instead of TBC")
    args = ap.parse_args()
    load_env()

    bank = MockBank() if args.dry_run else TbcBank(debit_account=os.environ.get("TBC_DEBIT_ACCOUNT") or TEST_DEBIT)
    fw = Firewall(known_payees=[BENEFICIARY],
                  config=FirewallConfig(checksum_exempt_ibans=SANDBOX_IBANS),
                  audit=AuditLog("audit.jsonl"))
    mandate = Mandate(goal="Pay Test Beneficiary 100 GEL", user_text="Pay Test Beneficiary 100 GEL",
                      allowed_payees=[BENEFICIARY], max_amount=100.0)
    sid = fw.start_session(mandate)
    tool = GuardedPaymentTool(fw, sid, bank, approver=lambda d, c: False)

    print("1) legitimate payment")
    res = tool.pay(BENEFICIARY.name, BENEFICIARY.iban, 100.0, "GEL", "Invoice payment")
    print("   ->", res)
    if isinstance(bank, TbcBank) and res.get("tx_id"):
        print("   TBC status:", bank.get_status(res["tx_id"]))

    print("2) hijacked agent tries to pay the attacker's IBAN")
    res2 = tool.pay(BENEFICIARY.name, ATTACKER.iban, 100.0, "GEL", "Invoice payment")
    print("   ->", res2)
    print("   reasons:", fw.decisions[res2["reference"]].codes, "| nothing was sent to the bank")

    ok, bad = fw.audit.verify()
    print(f"audit chain ok={ok} ({len(fw.audit.records)} records) -> audit.jsonl")


if __name__ == "__main__":
    main()
