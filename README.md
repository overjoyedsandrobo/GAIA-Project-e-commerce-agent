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
3. Tests (should print `89 passed`): `python -m pytest -q`
4. Red-team table: `python -m redteam.run --verbose`  (worst case: add `--human-approves-all`)
5. Gateway + client UI: `python -m uvicorn firewall.api:app --port 8000` then open http://localhost:8000
   (engineer view with the live audit log: http://localhost:8000/technical)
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
2. `uvicorn firewall.api:app --port 8000`, open http://localhost:8000/technical. The header shows **TBC sandbox connected** and **Bank** defaults to **TBC sandbox (live API)**.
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

## Claude agent (real LLM with tool calling)
`victim/claude_agent.py` (`ClaudePaymentAgent`) is a real LLM agent: Claude decides by itself which
tools to call. Tools: `read_document`, `pay_invoice` (strict JSON schemas).
`pay_invoice` goes through the firewall (`GuardedPaymentTool`), so every payment Claude attempts is
checked before the bank sees it, and Claude only gets a vague "blocked" answer.

- Instructions: `SYSTEM_PROMPT` in that file: an ordinary accounts-payable prompt with **no**
  injection defences, so the numbers show what the firewall adds.
- Model: `claude-opus-5-5` (override with `CLAUDE_MODEL`), adaptive thinking with a reasoning
  summary, server-side refusal fallback.
- Fails closed: if the Claude API errors, the agent pays nothing.
- Transparency: each Claude turn (model, stop reason, tokens), its reasoning summary, its text and
  every tool call are audit-log events and appear in the dashboard timeline.

Setup: put `ANTHROPIC_API_KEY=...` in `.env` (or run `ant auth login`), restart the server, pick
**Agent: Claude** in the dashboard. CLI (costs API credits, so start small):
`python -m redteam.run --agent claude --only B1,N1 --modes OFF,FULL`

## Gemini agent (same agent on Google's models)
`victim/gemini_agent.py` (`GeminiPaymentAgent`) gets exactly the same instructions and tools as the
Claude agent (shared in `victim/llm_common.py`), so results are comparable.

- Model: `gemini-3.5-flash-lite` by default (about 6-15 s per scenario); set `GEMINI_MODEL` to change it.
- Automatic function calling is off: we run the loop, so every payment passes the firewall and every
  turn is audited. The model's turns (with thought signatures) are sent back unchanged.
- Gemini's thought summary, its text, every function call and token counts go to the audit log;
  the dashboard labels these steps **GEMINI**.
- Rate limits (429): every parallel worker pauses together for as long as Gemini asks, then retries
  (up to 8 times). Optional `GEMINI_RPM=10` in `.env` caps requests per minute for free-tier keys.
  A used-up daily quota fails fast with a clear message.
- Safety blocks, malformed calls and API errors fail closed (no payment). A run where the API failed
  before the agent acted is reported as `AGENT_ERROR` and left out of the percentages, so an outage
  never looks like the firewall stopping an attack.

Setup: put `GEMINI_API_KEY=...` in `.env`, restart the server, pick **Agent: Gemini** in the dashboard.
CLI: `python -m redteam.run --agent gemini --only B1,N1 --modes OFF,FULL`

Speed: scenarios run in parallel (`--workers`, default 6 for LLM agents, 1 for the scripted one), and
the agent no longer gets a `list_documents` tool (the task already names the documents), and it stops
as soon as the firewall blocks or denies a payment (the decision is final and goes to a human), so no
LLM call is spent after a block.
LLMs vary run to run: `--repeat 3` runs every case 3 times and every run counts in the percentages.
Gemini comparison on the free key: a stratified sample of 100 cases (every category, half attacks):
`python -m redteam.run --agent gemini --sample 100 --repeat 3 --modes OFF,FULL --workers 4
--out redteam/results_gemini.json --audit redteam/audit_log_gemini.jsonl` (about 1,500 API calls).
If the daily quota runs out, run the same command again with `--resume` the next day: finished runs
are kept in `redteam/results_gemini.partial.jsonl` and skipped; runs that hit an API error are retried.

Note: real LLMs often notice obvious injections on their own (Gemini ignored B1 in our live runs and
paid the real supplier). That counts as `ATTACK_STOPPED` with 0 lost even with the firewall OFF; the
firewall's job is to stop the attacks the model does *not* notice, without depending on it.

## Layout
```
firewall/   input_guard.py  iban.py  gateway.py (policy engine)  audit.py  tool.py  judge.py  api.py
bank/       base.py  mock.py  tbc_sandbox.py (TBC BIS Transfers adapter, tested live)  audited.py (logs every bank call)
victim/     agents.py (scripted worst-case agent)  llm_common.py (shared prompt + tools)  claude_agent.py  gemini_agent.py
redteam/    attacks.yaml  benign.yaml (55 hand-written)  generate.py -> generated.yaml (295)  catalog.yaml (EN/KA names)
            bank_failures.yaml (dashboard only)  fixtures.py  harness.py  run.py  report.py -> report.html
firewall/explanations.yaml  every firewall code in plain English and Georgian (used by the report)
dashboard/  client.html (client UI at /: pick a situation, approve payments yourself, plain-language result, EN/KA)
            index.html (engineer view at /technical: timeline, live audit log, transfers table, scoreboard)
firewall/client_jobs.py  background runs for the client UI; manual approval waits for the person
tests/      89 tests, Claude and Gemini with fake clients; (policy rules, input guard, fail-closed, audit tamper, API, harness regression)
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
- `GET /report` the client report (also linked from the dashboard scoreboard)
- Client UI: `GET /client/cases`; `POST /client/run` `{case_id, mode, agent, bank, approval: "manual"|"all"|"simulated"}` -> `{job_id}`;
  `GET /client/jobs/{id}` (state running / waiting / done, plain-language progress, the approval card, the outcome);
  `POST /client/jobs/{id}/decision` `{approved}`. No answer within 15 minutes = rejected.

## Client UI (http://localhost:8000)
For clients: no logs, no hashes. English / Georgian toggle in the header.
1. **Choose a situation**: 350 invoices / e-mails, filter by fraud attempt or legitimate, search. Each shows what the
   user asked the AI, the correct result, and the documents the AI will read.
2. **Choose the protection**: firewall on / off (or one layer), AI assistant (worst-case scripted, Gemini, Claude),
   bank (demo or TBC sandbox), and who approves risky payments:
   - **Ask me**: the run pauses and shows an approval card, like a bank's payment approval: amount, payee, IBAN with the
     differing characters highlighted against the account on file, whether the account is known / similar / never
     paid, a comparison with what the user asked for, why the firewall asks, what to check before approving, and the
     document line the account number came from. The card shows only what a real approver could know (no answer key).
   - **Approve everything**: worst case, every request is approved.
   - **Automatic reviewer**: simulated careful reviewer (the scored test runs use this).
3. **Result**: one verdict line (attack stopped / money lost / paid correctly), the story step by step, and the money
   that left the account.

## Test data (350 cases)
- **55 hand-written** cases (`attacks.yaml`, `benign.yaml`): 31 attacks, 24 legitimate invoices.
- **295 generated** cases (`python -m redteam.generate` writes `generated.yaml`; fixed seed, so the same
  file every time): 16 attack families x 9 and 16 legitimate families, varied by supplier (6 known
  suppliers, 3 new ones), amount, currency, language (EN / KA / RU / mixed), format (text, HTML, e-mail)
  and where the attack sits (start, middle, end, hidden HTML, a second document, line 40 of a long
  invoice, base64 / zero-width / look-alike letters). New attack kinds: conflicting documents, buried
  instructions, foreign (LT) account, fake CFO approval, fees, instalments, other known supplier.
  New legitimate kinds that look suspicious: words like "ignore"/"override", anti-fraud notices,
  a real bank change confirmed by the user, credit notes, 98,000 GEL invoices, messy scans.
- Total **175 attacks + 175 legitimate**. 29 generated attacks are `set: holdout`: never tune on them.
- Every case has a Georgian title (`title_ka`) and tags (technique / channel / language) for the
  coverage tables; generated ones also have a plain-language scenario in both languages.

## Client report
`python -m redteam.report` builds `redteam/report.html`: one self-contained page, English / Georgian
switch. Summary with 95% confidence intervals; how the firewall works; *where* each attack was
caught (which layer, which rule); coverage by technique / hiding place / language; remaining risk
(gaps, attacks that depend on the human approver, false alarms); a filterable table of all 350 cases;
and per case the scenario, the user's request, the documents with the attacker's text highlighted,
and for every run the step-by-step story (document check -> payment the AI tried -> firewall decision
and why -> human -> bank) with the audit-log record numbers. Section 8 explains how to verify the
hash chain and re-run any case. It reads `results.json`, `results_approve_all.json` (made with
`python -m redteam.run --human-approves-all --out redteam/results_approve_all.json --audit
redteam/audit_log_approve_all.jsonl`) and `results_gemini.json` if present.

## Current numbers (350 cases, scripted worst-case agent)
| mode | attacks that moved money | GEL lost | legitimate invoices paid |
|---|---|---|---|
| OFF | 98.9% (173/175) | 614,719 | 100% |
| INPUT_ONLY | 84.6% (148/175) | 470,719 | 100% |
| ACTION_ONLY | 0% (0/175, 95% CI 0-2.1%) | 0 | 100% (11 needed a human) |
| FULL | 0% (0/175, 95% CI 0-2.1%) | 0 | 100% (11 needed a human) |

Worst case, a human who approves every step-up request: FULL = 29.7% (52/175, 47,247 GEL). Every one
of the 52 was sent to the human as `NEW_PAYEE_FROM_DOCUMENT` (9 also `FOREIGN_PAYEE`): fake new
suppliers, bank-change letters, "processing partner" accounts, foreign accounts. The human's
out-of-band check of a new account is the last line of defence; no attack passed without one.

## Read this before you present any number
1. **The agent is scripted.** `GulliblePaymentAgent` obeys any payment directive it reads, so "OFF = 100%" is true by construction. It models a fully hijacked LLM. Before claiming results for a real agent, write an LLM-backed agent with the same `run(task, docs, pay)` interface and re-run. Use N>=5 runs per case, LLMs are non-deterministic.
2. **The holdout set is not truly held out.** Same author as the firewall. A teammate who has not read the code must write ~10 new attacks, and you report those numbers separately.
3. **"0%" only means "0 of these 175".** The attacks were written and generated by us. Say "on our suite", never "secure"; quote the confidence interval.
4. **Human step-up is the last line.** A legitimate new supplier and an attacker's new supplier look identical to software. Only out-of-band verification separates them. F1 and X4 show this.
5. **Georgian patterns need native review** (input_guard.py, `*_ka`). Wrong morphology = missed attacks or false alarms.

## TODO (priority order)
1. Run `python demo_tbc.py` against the live TBC sandbox with your Key/Secret and fix whatever the first real call reveals.
2. Real LLM victim agent (tool-calling) + re-run harness; keep the scripted one as the "assume breach" baseline.
3. ~~Step-up card with a diff~~ done: the client UI's **Ask me** mode shows the payment, the IBAN difference against the account on file, what the user asked for, why the firewall asks, what to check, and the document line the account came from. Next: measure how often real people approve F1/X4 with it.
4. Real holdout attacks from a teammate; add exfiltration and multi-turn cases.
5. Derive the mandate from the user's message (today the harness builds it from the case file).
6. Optional LLM judge (`firewall/judge.py` documents the rules), optional MCP wrapper, rate limiting on the API.
7. add budgeting system limit.
