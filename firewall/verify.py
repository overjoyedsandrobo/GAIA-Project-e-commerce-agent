"""Independently verify an audit log:  python -m firewall.verify audit.jsonl

Re-computes sha256(prev_hash + canonical_json(seq, ts, type, payload)) for every record.
Editing, deleting, inserting or reordering any record breaks the chain from that point on.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

from .audit import verify_records


def main() -> None:
    if len(sys.argv) != 2:
        sys.exit("usage: python -m firewall.verify <audit.jsonl>")
    with Path(sys.argv[1]).open("r", encoding="utf-8") as fh:
        recs = [json.loads(line) for line in fh if line.strip()]
    ok, bad = verify_records(recs)
    head = recs[-1]["hash"] if recs else "-"
    print(f"{len(recs)} records - hash chain " + ("INTACT" if ok else f"BROKEN at seq {bad}")
          + f" - head hash {head}")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
