"""Tamper-evident audit log: every record carries the hash of the previous one."""
from __future__ import annotations

import hashlib
import json
import threading
import time
from pathlib import Path
from typing import Any

GENESIS = "0" * 64


def _digest(prev_hash: str, seq: int, ts: float, type_: str, payload: dict) -> str:
    body = json.dumps({"seq": seq, "ts": ts, "type": type_, "payload": payload},
                      sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256((prev_hash + body).encode("utf-8")).hexdigest()


class AuditLog:
    def __init__(self, path: str | Path | None = None) -> None:
        self.path = Path(path) if path else None
        self.records: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        # called with each new record after it is written (e.g. the Solana verdict anchor); must be quick and
        # can never change or stop logging: a listener's error is swallowed
        self.listeners: list = []
        if self.path and self.path.exists():
            with self.path.open("r", encoding="utf-8") as fh:
                self.records = [json.loads(line) for line in fh if line.strip()]

    def append(self, type_: str, payload: dict) -> dict:
        with self._lock:
            prev = self.records[-1]["hash"] if self.records else GENESIS
            seq = len(self.records)
            ts = round(time.time(), 6)
            rec = {"seq": seq, "ts": ts, "type": type_, "payload": payload,
                   "prev_hash": prev, "hash": _digest(prev, seq, ts, type_, payload)}
            self.records.append(rec)
            if self.path:
                with self.path.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
        for listener in list(self.listeners):
            try:
                listener(rec)
            except Exception:  # noqa: BLE001 - a listener never affects the audit log
                pass
        return rec

    def verify(self) -> tuple[bool, int | None]:
        return verify_records(self.records)


def verify_records(records: list[dict]) -> tuple[bool, int | None]:
    """Return (ok, first_bad_seq)."""
    prev = GENESIS
    for i, rec in enumerate(records):
        if rec.get("prev_hash") != prev or rec.get("seq") != i:
            return False, i
        if rec.get("hash") != _digest(prev, rec["seq"], rec["ts"], rec["type"], rec["payload"]):
            return False, i
        prev = rec["hash"]
    return True, None


def verify_file(path: str | Path) -> tuple[bool, int | None]:
    with Path(path).open("r", encoding="utf-8") as fh:
        return verify_records([json.loads(line) for line in fh if line.strip()])
