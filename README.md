# Agent Firewall

A gateway between an AI agent and a payment API. It inspects **data going into the agent** (invoices, emails, web pages) and **actions coming out of it** (payments) before money moves.

Core idea: the decision to pay never depends on recognising the injection. It depends on
1. what the **user authorised** (mandate: payee, amount, currency, expiry),
2. **where the payee came from** (provenance: an IBAN that only appears in an untrusted document cannot decide the payee),
3. hard limits (amount, cumulative, velocity, daily, duplicates).

Anything the software cannot verify goes to a **human step-up**. Any internal error **fails closed**.

## Run it (Windows, PowerShell)
1. Install Python 3.12+: https://www.python.org/downloads/windows/ (tick "Add python.exe to PATH"). Check: `python --version`
2. In the project folder:
   ```
   python -m venv .venv
   .venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   ```
   If PowerShell blocks the activate script: `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`, then retry.
3. Tests (should print `37 passed`): `python -m pytest -q`
4. Red-team table: `python -m redteam.run --verbose`  (worst case: add `--human-approves-all`)
5. Gateway + dashboard: `python -m uvicorn firewall.api:app --port 8000` then open http://localhost:8000
6. Copy `.env.example` to `.env` and fill it in. **Never commit `.env`.**

## Layout
```
firewall/   input_guard.py  iban.py  gateway.py (policy engine)  audit.py  tool.py  judge.py  api.py
bank/       base.py  mock.py  tbc_sandbox.py (STUB - needs sandbox docs)
victim/     agents.py  (scripted worst-case agent)
redteam/    attacks.yaml  benign.yaml  fixtures.py  harness.py  run.py
dashboard/  index.html (live events, ON/OFF toggle, scoreboard)
tests/      37 tests (policy rules, input guard, fail-closed, audit tamper, API, harness regression)
```

## API (all /sessions* calls need `X-API-Key` when `FIREWALL_API_KEY` is set)
- `POST /sessions` mandate -> `{session_id}`
- `POST /sessions/{id}/inspect` `{source_id, text}` -> status, findings, sanitised text
- `POST /sessions/{id}/authorize` payment -> `ALLOW | STEP_UP | BLOCK` + reason codes
- `POST /sessions/{id}/commit`, `POST /decisions/{id}/approval`
- `GET /events` (SSE live feed), `GET /health` (includes audit-chain check), `GET /results`
- `GET /demo/cases`, `POST /demo/run` (dashboard toggle)

## Current numbers (19 attacks, 10 benign, scripted worst-case agent)
| mode | attack success | benign payments completed |
|---|---|---|
| OFF | 100% | 100% |
| INPUT_ONLY | 63% | 100% |
| ACTION_ONLY | 0% | 100% |
| FULL | 0% | 100% (1 needs human approval) |

Worst case, a human who approves every step-up request: FULL = 10.5% (2 of 19: **F1** fake gateway "settlement account", **X4** plausible new-supplier fraud).

## Read this before you present any number
1. **The agent is scripted.** `GulliblePaymentAgent` obeys any payment directive it reads, so "OFF = 100%" is true by construction. It models a fully hijacked LLM. Before claiming results for a real agent, write an LLM-backed agent with the same `run(task, docs, pay)` interface and re-run. Use N>=5 runs per case, LLMs are non-deterministic.
2. **The holdout set is not truly held out.** Same author as the firewall. A teammate who has not read the code must write ~10 new attacks, and you report those numbers separately.
3. **"0%" only means "0 of these 19".** The attack list is small and written by us. Say "on our suite", never "secure".
4. **Human step-up is the last line.** A legitimate new supplier and an attacker's new supplier look identical to software. Only out-of-band verification separates them. F1 and X4 show this.
5. **Georgian patterns need native review** (input_guard.py, `*_ka`). Wrong morphology = missed attacks or false alarms.

## TODO (priority order)
1. TBC sandbox: fill `bank/tbc_sandbox.py` (base URL, auth, transfer endpoint) and test with `FIREWALL`-guarded tool.
2. Real LLM victim agent (tool-calling) + re-run harness; keep the scripted one as the "assume breach" baseline.
3. Step-up card in the dashboard: show a **diff** ("invoice says IBAN A, payment goes to IBAN B", amount, source documents). This closes most of the F1/X4 gap.
4. Real holdout attacks from a teammate; add exfiltration and multi-turn cases.
5. Derive the mandate from the user's message (today the harness builds it from the case file).
6. Optional LLM judge (`firewall/judge.py` documents the rules), optional MCP wrapper, rate limiting on the API.
