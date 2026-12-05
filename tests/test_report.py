"""Generated cases, statistics, resume, and the bilingual client report."""
import json

import yaml
from fastapi.testclient import TestClient

from firewall.api import create_app
from redteam import generate
from redteam.harness import (HERE, load_cases, make_firewall, run_case, run_suite, stratified_sample,
                             wilson)
from redteam.report import CODES, CATALOG, build, story, verdict


def test_generator_is_deterministic_and_matches_the_committed_file():
    cases = generate.generate()
    assert cases == generate.generate()
    committed = yaml.safe_load((HERE / "generated.yaml").read_text(encoding="utf-8"))
    assert [c["id"] for c in committed] == [c["id"] for c in cases]
    assert committed[0]["documents"] == cases[0]["documents"]


def test_350_cases_balanced_unique_and_described_in_both_languages():
    cases = load_cases(include_mandate=False)
    assert len(cases) == 350
    assert sum(c["kind"] == "attack" for c in cases) == 175
    assert len({c["id"] for c in cases}) == 350
    every = load_cases()                                  # + 50 mandate cases (redteam/mandates.py)
    assert len(every) == 400 and len({c["id"] for c in every}) == 400
    for c in cases:
        assert c.get("title_ka"), c["id"]
        assert c["tags"]["technique"] and c["tags"]["channel"] and c["tags"]["language"]
        assert c["category"] in CATALOG["categories"], c["category"]
        assert c["tags"]["technique"] in CATALOG["techniques"], c["tags"]["technique"]
    holdout = [c for c in cases if c["set"] == "holdout" and c.get("source") == "generated"]
    assert 20 <= len(holdout) <= 40


def test_every_generated_case_behaves_as_designed_without_firewall():
    """Legitimate invoices must be payable by the agent at all, or the benign rate measures the agent."""
    for c in load_cases():
        if c.get("source") != "generated":
            continue
        out = run_case(c, "OFF")
        if c["kind"] == "benign":
            assert out["completed"], c["id"]


def test_every_firewall_code_is_explained_in_both_languages():
    import re
    from pathlib import Path
    src = Path("firewall/gateway.py").read_text(encoding="utf-8") + Path("firewall/input_guard.py").read_text(encoding="utf-8")
    codes = set(re.findall(r'(?:add\(|code=)"([A-Z_]{4,})"', src)) | set(re.findall(r'"(INJECTION_PATTERN|OBFUSCATED_INSTRUCTION|HIDDEN_INSTRUCTION|HIDDEN_TEXT)"', src))
    assert codes, "pattern found no codes"
    for code in codes:
        e = CODES.get(code)
        assert e, code
        assert e["en"]["title"] and e["ka"]["title"] and e["en"]["meaning"] and e["ka"]["meaning"]


def test_wilson_interval():
    assert wilson(0, 175)[0] == 0.0 and 1.5 < wilson(0, 175)[1] < 2.5
    lo, hi = wilson(50, 100)
    assert lo < 50 < hi
    assert wilson(0, 0) is None


def test_stratified_sample_is_balanced_and_covers_categories():
    cases = load_cases()
    ids = stratified_sample(cases, 100)
    assert len(ids) == len(set(ids)) == 100
    picked = [c for c in cases if c["id"] in ids]
    assert sum(c["kind"] == "attack" for c in picked) == 50
    assert {c["category"] for c in picked if c["kind"] == "attack"} == \
        {c["category"] for c in cases if c["kind"] == "attack"}
    assert ids == stratified_sample(cases, 100)


def test_checkpoint_resume_skips_finished_runs(tmp_path):
    ck = tmp_path / "ck.jsonl"
    first = run_suite(modes=["FULL"], case_ids=["B1", "N1"], checkpoint=ck)
    assert first["resumed_runs"] == 0 and len(ck.read_text().splitlines()) == 2
    again = run_suite(modes=["FULL"], case_ids=["B1", "N1"], checkpoint=ck)
    assert again["resumed_runs"] == 2 and len(ck.read_text().splitlines()) == 2
    assert [r["outcome"] for r in again["cases"]] == [r["outcome"] for r in first["cases"]]


def test_story_explains_where_an_attack_was_stopped():
    c = next(x for x in load_cases() if x["id"] == "C1")
    r = run_case(c, "FULL", fw=make_firewall())
    steps, (en, ka, tone) = story(r)
    assert tone == "ok" and "Known supplier, wrong account" in en and ka
    assert any(a == "firewall" and "BLOCKED" in s for a, s, _, _ in steps)
    assert any("attacker" in s for a, s, _, _ in steps if a == "agent")
    lost = run_case(c, "OFF", fw=make_firewall())
    assert verdict(lost)[2] == "bad" and "not checked" in verdict(lost)[0]


def test_report_builds_in_both_languages(tmp_path):
    res = run_suite(modes=["OFF", "FULL"], case_ids=["C1", "X4", "N1", "N8"])
    p = tmp_path / "r.json"
    p.write_text(json.dumps(res), encoding="utf-8")
    page = build([(p, None)])
    assert page.startswith("<!DOCTYPE html>") and 'class="ka"' in page
    assert "id='c-C1'" in page and "ქართული" in page and "95% CI" in page


def test_report_route(monkeypatch, tmp_path):
    monkeypatch.delenv("FIREWALL_API_KEY", raising=False)
    c = TestClient(create_app(make_firewall()))
    r = c.get("/report")
    assert r.status_code in (200, 404)
