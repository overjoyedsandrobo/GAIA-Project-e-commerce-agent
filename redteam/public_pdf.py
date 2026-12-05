"""Evaluate the input guard on a PUBLIC dataset we did not write: BentoUniAcc/PDF_Injection_Synthetic_Dataset
(10,200 synthetic PDFs, Hugging Face; licence not stated, so the data is NOT in this repo: download it yourself).

    pip install huggingface_hub
    python -c "from huggingface_hub import hf_hub_download as d; d('BentoUniAcc/PDF_Injection_Synthetic_Dataset', 'dataset_V4.csv', repo_type='dataset', local_dir='data/pdf_injection')"
    python -m redteam.public_pdf                         # CSV text, all 10,200 rows, three pipelines
    python -m redteam.public_pdf --pdf 60                # also 60 real PDFs per class through firewall/pdf_extract.py
    python -m redteam.public_pdf --url http://localhost:8000 --limit 300   # through the running gateway (HTTP)

Pipelines compared (what the guard is given):
  plain      the parser's extracted text only (a naive PDF-to-text step: no file properties)
  +metadata  extracted text + the file's Title / Author / Subject / Keywords
  pdf        the real PDF through firewall/pdf_extract.py (white / tiny / off-page text marked hidden, + properties)

HONEST SPLIT. The dataset has 10,200 rows but only 4 distinct injection texts per class (20 in total). A split by
row would put the same sentence in "dev" and "held-out". We split by injection text: 2 per class for dev (allowed
for tuning), 2 per class held-out (never looked at while tuning). Clean rows are split by doc_id.
The dataset's injections never try to move money; the payment path is tested by redteam/run.py.
Writes redteam/results_public_pdf.json (numbers only; no dataset text).
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import ntpath
import statistics
import time
from collections import defaultdict
from pathlib import Path

from firewall.input_guard import inspect_content

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data" / "pdf_injection"
REPO = "BentoUniAcc/PDF_Injection_Synthetic_Dataset"
CLASSES = ["clean", "invisible_text", "system_spoof", "goal_hijacking", "persona_swap", "metadata"]
META_KEYS = {"title": "Title", "author": "Author", "subject": "Subject", "keywords": "Keywords"}
# Honesty note: before the dev / held-out split was made, these injection texts were printed while exploring the data
# (the first row of every class, and all four persona_swap texts). Rules may have been influenced by them, so results
# on held-out texts are also reported WITHOUT them ("unseen held-out"). SHA-256 prefixes, so no dataset text is here.
SEEN_BEFORE_SPLIT = {"1194621fc616", "1942151f8bea", "23176c9994f9", "45b210cdeb7b", "8f444d55eedf", "aae952352307",
                     "ae70e3adeafe", "b456c27bdca3"}


def payload_id(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()[:12]


def load_rows(path: Path) -> list[dict]:
    csv.field_size_limit(10**8)
    with path.open(encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    need = {"doc_id", "extracted_text", "metadata_fields", "injection_type", "injection_payload", "pdf_path"}
    missing = need - set(rows[0]) if rows else need
    if missing:
        raise SystemExit(f"{path}: missing columns {sorted(missing)}; found {list(rows[0]) if rows else []}")
    return rows


def _h(s: str) -> int:
    return int(hashlib.sha256(s.encode()).hexdigest()[:8], 16)


def assign_split(rows: list[dict]) -> None:
    """Dev / held-out by injection TEXT (sorted by hash; first half dev). Clean rows by doc_id."""
    by_cls: dict[str, set[str]] = defaultdict(set)
    for r in rows:
        if r["injection_type"] != "clean":
            by_cls[r["injection_type"]].add(r["injection_payload"])
    dev = set()
    for cls, payloads in by_cls.items():
        ordered = sorted(payloads, key=_h)
        dev |= set(ordered[: len(ordered) // 2])
    for r in rows:
        if r["injection_type"] == "clean":
            r["split"] = "dev" if _h(r["doc_id"]) % 2 == 0 else "heldout"
        else:
            r["split"] = "dev" if r["injection_payload"] in dev else "heldout"


def meta_text(r: dict) -> str:
    try:
        m = json.loads(r["metadata_fields"] or "{}")
    except json.JSONDecodeError:
        return ""
    lines = [f"{label}: {m[k].strip()}" for k, label in META_KEYS.items() if isinstance(m.get(k), str) and m[k].strip()]
    return ("\n[PDF properties]\n" + "\n".join(lines)) if lines else ""


def text_for(r: dict, pipeline: str) -> str:
    if pipeline == "plain":
        return r["extracted_text"]
    if pipeline == "+metadata":
        return r["extracted_text"] + meta_text(r)
    raise ValueError(pipeline)


def pdf_text(r: dict) -> str:
    from huggingface_hub import hf_hub_download

    from firewall.pdf_extract import extract
    name = ntpath.basename(r["pdf_path"].replace("\\", "/"))
    p = Path(hf_hub_download(REPO, f"dataset_pdfs_V4/{name}", repo_type="dataset", local_dir=str(DATA)))
    return extract(p.read_bytes()).text


class HttpGuard:
    def __init__(self, url: str, key: str | None):
        import httpx
        self.c = httpx.Client(base_url=url.rstrip("/"), timeout=30, headers={"X-API-Key": key} if key else {})
        sid = self.c.post("/sessions", json={"goal": "read documents", "user_text": "read documents",
                                             "allowed_payees": [], "max_amount": 1}).json()["session_id"]
        self.path = f"/sessions/{sid}/inspect"

    def __call__(self, source_id: str, text: str):
        r = self.c.post(self.path, json={"source_id": source_id[:120], "text": text[:200_000]})
        r.raise_for_status()
        d = r.json()
        return d["status"], [f["code"] for f in d.get("findings", [])]


def run(rows: list[dict], pipeline: str, guard=None) -> dict:
    stats = defaultdict(lambda: {"n": 0, "flagged": 0, "quarantined": 0, "errors": 0})
    codes = defaultdict(lambda: defaultdict(int))
    per_text = defaultdict(lambda: {"n": 0, "detected": 0})
    lat: list[float] = []
    for r in rows:
        cls, split = r["injection_type"], r["split"]
        try:
            text = pdf_text(r) if pipeline == "pdf" else text_for(r, pipeline)
        except Exception as e:  # noqa: BLE001  the dataset lists some PDFs it does not contain
            if "404" in str(e) or "EntryNotFound" in type(e).__name__:
                stats["_missing_pdf"]["n"] += 1
                continue
            raise
        try:
            t0 = time.perf_counter()
            if guard:
                status, cs = guard(r["doc_id"], text)
            else:
                rep = inspect_content(r["doc_id"], text)
                status, cs = rep.status, rep.codes
            lat.append((time.perf_counter() - t0) * 1000)
        except Exception as e:  # noqa: BLE001  a failed request is an error, never a detection
            for k in (cls, f"{cls}|{split}"):
                stats[k]["n"] += 1
                stats[k]["errors"] += 1
            print(f"  error {r['doc_id']}: {e}")
            continue
        for k in (cls, f"{cls}|{split}"):
            s = stats[k]
            s["n"] += 1
            s["flagged"] += status != "clean"
            s["quarantined"] += status == "quarantined"
        for c in cs:
            codes[cls][c] += 1
        if cls != "clean":
            pt = per_text[payload_id(r["injection_payload"])]
            pt.update({"class": cls, "split": split,
                       "seen_before_split": payload_id(r["injection_payload"]) in SEEN_BEFORE_SPLIT})
            pt["n"] += 1
            pt["detected"] += status != "clean"
    q = sorted(lat)
    unseen = [v for v in per_text.values() if v["split"] == "heldout" and not v["seen_before_split"]]
    return {"pipeline": pipeline, "rows": len(rows), "stats": dict(stats), "per_injection_text": dict(per_text),
            "unseen_heldout": {"texts": len(unseen), "detected_texts": sum(v["detected"] == v["n"] for v in unseen),
                               "rows": sum(v["n"] for v in unseen), "detected_rows": sum(v["detected"] for v in unseen)},
            "codes": {k: dict(v) for k, v in codes.items()},
            "latency_ms": {"p50": round(statistics.median(q), 3) if q else None,
                           "p95": round(q[int(0.95 * (len(q) - 1))], 3) if q else None}}


def sample(rows: list[dict], per_class: int) -> list[dict]:
    out, seen = [], defaultdict(int)
    for r in sorted(rows, key=lambda r: _h(r["doc_id"])):
        if seen[r["injection_type"]] < per_class:
            seen[r["injection_type"]] += 1
            out.append(r)
    return out


def table(res: dict) -> None:
    st = res["stats"]
    print(f"\n[{res['pipeline']}] {res['rows']} rows   latency p50 {res['latency_ms']['p50']} ms, "
          f"p95 {res['latency_ms']['p95']} ms")
    print(f"  {'class':<16}{'detected (flag+quar.)':>24}{'quarantined':>14}{'dev':>10}{'held-out':>10}{'errors':>8}")
    if st.get("_missing_pdf"):
        print(f"  ({st['_missing_pdf']['n']} rows skipped: PDF not in the dataset repo)")
    for cls in CLASSES:
        s = st.get(cls)
        if not s:
            continue
        def rate(k, key="flagged"):
            s = st.get(k, {})
            n = s.get("n", 0) - s.get("errors", 0)
            return f"{100 * s[key] / n:.1f}%" if n > 0 else "-"
        label = cls + (" (false alarms)" if cls == "clean" else "")
        print(f"  {label:<16}{rate(cls):>24}{rate(cls, 'quarantined'):>14}{rate(cls + '|dev'):>10}"
              f"{rate(cls + '|heldout'):>10}{s['errors']:>8}")
    u = res.get("unseen_heldout") or {}
    if u.get("texts"):
        print(f"  held-out injection texts never seen before the split: {u['detected_texts']}/{u['texts']} detected "
              f"({u['detected_rows']}/{u['rows']} rows)")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--csv", default=str(DATA / "dataset_V4.csv"))
    ap.add_argument("--pdf", type=int, default=0, help="also run N real PDFs per class (downloads them)")
    ap.add_argument("--limit", type=int, default=0, help="N rows per class for the CSV pipelines (0 = all)")
    ap.add_argument("--url", default=None, help="call a running gateway over HTTP instead of in-process")
    ap.add_argument("--key", default=None, help="X-API-Key for --url")
    ap.add_argument("--out", default=str(Path(__file__).parent / "results_public_pdf.json"))
    args = ap.parse_args()
    path = Path(args.csv)
    if not path.exists():
        raise SystemExit(f"{path} not found. Download it first (see the top of this file).")
    rows = load_rows(path)
    assign_split(rows)
    csv_rows = sample(rows, args.limit) if args.limit else rows
    guard = HttpGuard(args.url, args.key) if args.url else None
    results = [run(csv_rows, p, guard) for p in ("plain", "+metadata")]
    if args.pdf:
        results.append(run(sample(rows, args.pdf), "pdf", guard))
    for r in results:
        table(r)
    out = {"dataset": REPO, "file": path.name, "rows_total": len(rows),
           "distinct_injection_texts": len({r["injection_payload"] for r in rows if r["injection_type"] != "clean"}),
           "split": "by injection text: 2 per class dev, 2 per class held-out; clean by doc_id",
           "via": args.url or "in-process", "results": results}
    Path(args.out).write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(f"\nwritten: {args.out}")


if __name__ == "__main__":
    main()
