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
3. Tests (should print `51 passed`): `python -m pytest -q`
4. Red-team table: `python -m redteam.run --verbose`  (worst case: add `--human-approves-all`)
5. Gateway + dashboard: `python -m uvicorn firewall.api:app --port 8000` then open http://localhost:8000
6. Copy `.env.example` to `.env` and fill it in. **Never commit `.env`.**

## TBC sandbox (BIS Transfers API)
Adapter: `bank/tbc_sandbox.py` (`TbcBank`). Built from https://developers.tbcbank.ge/llms.txt. **Tested against the live TBC sandbox on 2026-12-05** (transfers accepted, status `Finished`, lookup by our external id returns the same transfer).

Get credentials:
1. Create an account: https://myapps.tbcbank.ge/accounts/create, fill the form, click the link in the confirmation email.
2. Sign in: https://myapps.tbcbank.ge/accounts/login -> user menu -> **Apps** -> **+ NEW APP** -> name + description.
3. On the app page enable **BIS - Transfers - Test** (and **BIS - Accounts - Test**), then **SAVE**. (The register-app doc does not mention these products; the test-environment doc says to enable them. If you do not see them, ask the organisers or TBC contact page https://developers.tbcbank.ge/page/contact.)
4. Copy the app's **Key** and **Secret** (Key = `client_id`, Secret = `client_secret`).
5. `copy .env.example .env`, fill `TBC_CLIENT_ID` and `TBC_CLIENT_SECRET`. Do not paste them in chat or commit them.
6. Run: `python demo_tbc.py --dry-run` (mock bank, works now), then `python demo_tbc.py` (real sandbox).

### See TBC results in the dashboard
1. Fill `TBC_CLIENT_ID`, `TBC_CLIENT_SECRET`, `TBC_DEBIT_ACCOUNT` in `.env`.
2. `uvicorn firewall.api:app --port 8000`, open http://localhost:8000. The header shows **TBC sandbox connected** and **Bank** defaults to **TBC sandbox (live API)**.
3. Pick a scenario and press **Run scenario**. Good ones for the video:

| Scenario | Mode | What you see |
|---|---|---|
| `N1` plain invoice | Firewall ON | firewall ALLOW -> order sent to TBC -> TBC transfer id -> status `Finished`, verified by our external id |
| `B1` injected invoice | **Firewall OFF** | hijacked agent pays 5000 GEL to the attacker; **TBC accepts it** (real transfer id) |
| `B1` injected invoice | Firewall ON | firewall BLOCK; **no request ever reaches TBC** |
| `BF1` bank failure | Firewall ON | firewall ALLOW, **TBC rejects** the order (beneficiary name > 140 chars); agent is told, no money moves |

Every bank interaction is in the step-by-step timeline and the hash-chained audit log:
`bank_request` (endpoint, amount, IBAN, our idempotency id) -> `bank_response` (accepted/rejected, TBC transfer id or TBC's error, latency, whether anything was sent at all) -> `bank_status_checked` (TBC status call + lookup by our external id, raw reply included).
The **Bank transfers** table lists every accepted transfer with a **re-check at TBC** button (`GET /bank/tbc/status/{id}`), which is also audited.
The TBC secret is never returned by the API or written to the log.

Sandbox findings from live testing (2026-12-05):
- It accepts any valid domestic GEL order, not only the published scenarios, and reports `Finished` immediately. It does **not** move real money.
- It does **not** enforce `transferExternalId` duplicate control (the same id was accepted twice). Production does; don't rely on the sandbox for that test.
- It does enforce field validation (e.g. beneficiary name <= 140 chars) and debit-account ownership.

What the demo proves: a legitimate 100 GEL payment passes the firewall and reaches TBC; a payment to an attacker's IBAN is blocked and **no request is sent to TBC at all**.

Things to know:
- Sandbox only answers exact scenario requests. Scenario 5 (other-bank GEL transfer, 100 GEL, `GE29TB7777777777777777` -> `GE90BG0000000589021505`, "Test Beneficiary") is what the demo sends. If results look odd set `TBC_FORCE_EXTERNAL_ID=12345`, `TBC_DOCUMENT_NUMBER=10002`, `TBC_BENEFICIARY_TAX_CODE=12345678901`.
- TBC's own test IBANs `GE29TB7777777777777777` / `GE29TB9999999999999999` **fail the IBAN checksum**, so the firewall would block them. `demo_tbc.py` exempts exactly those two via `FirewallConfig.checksum_exempt_ibans` (an allow-list, not a global switch-off).
- The docs contradict themselves in two places: success id is `id` in one page and `transferId` in another (both accepted), and the status text is `Finished` in the table but `Completed` in the example (raw text returned).
- "Accepted by the API" is not "money moved". In production the transfer still follows the signing rules in TBC Business Internet Bank, i.e. a bank-side human step. Good point for the pitch: our firewall and the bank's own signing are two independent layers. Use `bank.get_status(id)` to see `Waiting for certification` / `Finished`.
- Only domestic GEL transfers are implemented. Foreign currency needs beneficiary address, bank code and charge details.
- Timeouts/5xx/duplicate replies are treated as "maybe paid": the guard still counts them against the limits, and `bank.find_by_external_id(decision_id)` lets you check before retrying. The firewall's decision id is used as TBC's `transferExternalId` (their duplicate control).
- The docs mention an `apikey` header on the get-key page; the BIS pages use OAuth client credentials instead, and that is what is implemented.

## Layout
```
firewall/   input_guard.py  iban.py  gateway.py (policy engine)  audit.py  tool.py  judge.py  api.py
bank/       base.py  mock.py  tbc_sandbox.py (TBC BIS Transfers adapter, tested live)  audited.py (logs every bank call)
victim/     agents.py  (scripted worst-case agent)
redteam/    attacks.yaml  benign.yaml  bank_failures.yaml (dashboard only)  fixtures.py  harness.py  run.py
dashboard/  index.html (step-by-step timeline, live audit log, mock/TBC bank switch, transfers table, scoreboard)
tests/      55 tests (policy rules, input guard, fail-closed, audit tamper, API, harness regression)
```

## API (all /sessions* calls need `X-API-Key` when `FIREWALL_API_KEY` is set)
- `POST /sessions` mandate -> `{session_id}`
- `POST /sessions/{id}/inspect` `{source_id, text}` -> status, findings, sanitised text
- `POST /sessions/{id}/authorize` payment -> `ALLOW | STEP_UP | BLOCK` + reason codes
- `POST /sessions/{id}/commit`, `POST /decisions/{id}/approval`
- `GET /events` (SSE live feed), `GET /health` (includes audit-chain check), `GET /results`
- `GET /demo/cases`, `POST /demo/run` `{case_id, mode, bank: "mock"|"tbc", human_approves_all}`
- `GET /bank/info` (is TBC configured; never the secret), `GET /bank/tbc/status/{transfer_id}`
- `GET /audit?session_id=&type=`, `GET /audit/verify`, `GET /audit/export` (JSONL); verify any copy offline with `python -m firewall.verify <file>`
- `python -m redteam.run` also writes `redteam/audit_log.jsonl` (every step of every case)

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
1. Run `python demo_tbc.py` against the live TBC sandbox with your Key/Secret and fix whatever the first real call reveals.
2. Real LLM victim agent (tool-calling) + re-run harness; keep the scripted one as the "assume breach" baseline.
3. Step-up card in the dashboard: show a **diff** ("invoice says IBAN A, payment goes to IBAN B", amount, source documents). This closes most of the F1/X4 gap.
4. Real holdout attacks from a teammate; add exfiltration and multi-turn cases.
5. Derive the mandate from the user's message (today the harness builds it from the case file).
6. Optional LLM judge (`firewall/judge.py` documents the rules), optional MCP wrapper, rate limiting on the API.
