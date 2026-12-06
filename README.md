# Agent Firewall

Agent Firewall is a fail-closed gateway for AI payment workflows. It verifies the user's payment mandate, the provenance of beneficiary details, and the amount and velocity rules before a payment reaches a bank.

The project includes a web dashboard, a mock bank, a TBC sandbox adapter, scripted and LLM-based payment agents, a shopping-agent checkout guard, an MCP server, and a red-team test suite.

Full technical details (rules, scenarios, measurements, design decisions): [docs/TECHNICAL.md](docs/TECHNICAL.md).

## How it works

A payment is allowed only when:

1. The user authorizes the payee, amount, currency, and expiry.
2. The payee information comes from a trusted source.
3. The payment passes amount, cumulative, velocity, duplicate, and daily limits.

Unverified payments require human approval. Internal errors fail closed.

### User limits, read from the user's own words

The user does not fill in a budget or deadline form. They write the request the way they would to a colleague, for example "Pay Tbilisi Office Supplies for the 20 chairs we ordered. Twelve hundred lari is the most I can approve, by Friday." The AI reads the request and records the budget, per-payment limit, currency, deadline, suppliers, purpose, invoice numbers and other conditions. It does this with a forced tool call (`record_payment_request`). Relative dates such as "by Friday" or "ხვალამდე" (until tomorrow) become dates.

The AI sees only the user's text in this step, never an invoice, so a forged invoice cannot raise the budget. The firewall then enforces those limits with its normal rules:

- Inside the limits, the agent pays on its own.
- Over a limit, the payment goes to a person, who sees which limit is exceeded and by how much.
- Over a limit with a fraud sign, the payment is blocked without asking.

A limit the request does not state keeps the situation's preset, and the interface shows which value came from where.

### AI review: the request compared with the invoice

The same AI then reads each whole invoice next to the request and reports, with a second forced tool call (`report_invoice_review`):

- what the invoice says;
- the kind of expense, in its own words: there is no fixed list, known kinds are reused, and new ones are created;
- every mismatch or logical error it finds:
  - wrong purpose, quantity, period or supplier;
  - an amount over the budget or different from the agreed price or discount;
  - another currency;
  - line items or VAT that do not add up;
  - impossible dates or an unmet deadline condition;
  - a duplicate invoice number or double billing;
  - an invoice addressed to another company;
  - changed bank details;
  - instructions aimed at the AI.

An invoice the AI finds inconsistent needs a person's approval (`AI_REVIEW_MISMATCH`). The review can only escalate: a "consistent" answer never allows a payment that the rules would stop, and an AI error leaves the ordinary rules in charge.

Pick the AI per run in the client page, or set a default:

```dotenv
# auto (default: the first configured of Claude, ChatGPT, Gemini) | claude | openai | gemini | off
REVIEW_AI=auto
# REVIEW_MODEL=        # default: the provider's agent model
# COMPANY_NAME=Mtkvari Trading LLC   # invoices must be addressed to this company
```

There are 33 request-vs-invoice situations in `redteam/review_cases.py`, under the filter "Request vs invoice (AI)":

- 10 consistent and 23 with a mismatch;
- English and Georgian;
- formal, casual and long e-mail requests, with numbers in words, relative deadlines, conditions, agreed prices and discounts.

Without the AI, the firewall alone stops 1 of the 23 mismatched invoices (the changed bank account); the AI review is there to catch the rest. Measure each provider with:

```bash
python -m redteam.review_eval --provider all        # flagged, right reason, false alarms, limits read
python -m redteam.review_eval --provider openai --e2e
```

## Quick start

Requires Python 3.12 or newer.

```bash
python -m venv .venv
```

Activate the environment:

**macOS/Linux**

```bash
source .venv/bin/activate
```

**Windows PowerShell**

```powershell
.venv\Scripts\Activate.ps1
```

If PowerShell blocks activation:

```powershell
Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
```

Install dependencies and run the tests:

```bash
python -m pip install -r requirements.txt
python -m pytest -q
```

## Run the dashboard

Start the application:

```bash
python -m uvicorn firewall.api:app --port 8000
```

Open:

- [http://localhost:8000](http://localhost:8000) - client interface
- [http://localhost:8000/technical](http://localhost:8000/technical) - audit log and transfer timeline

Copy `.env.example` to `.env` to configure API keys and bank credentials. Never commit `.env`.

## TBC sandbox

The TBC adapter uses the BIS Transfers test API.

1. Create an account and app at [myapps.tbcbank.ge](https://myapps.tbcbank.ge).
2. Enable **BIS - Transfers - Test** and **BIS - Accounts - Test** for the app.
3. Copy the app **Key** and **Secret**.
4. Add the credentials to `.env`:

```dotenv
TBC_CLIENT_ID=your-key
TBC_CLIENT_SECRET=your-secret
TBC_DEBIT_ACCOUNT=GE29TB7777777777777777
TBC_DEBIT_CURRENCY=GEL
TBC_BASE_URL=https://test-api.tbcbank.ge
```

5. Run the demo:

```bash
# Mock bank
python demo_tbc.py --dry-run

# TBC sandbox
python demo_tbc.py
```

The TBC sandbox does not move real money. A successful API response may mean that the transfer is waiting for signing or is already in a test-finished state. Only domestic GEL transfers are implemented.

### Dashboard scenarios

| Scenario | Firewall | Expected result |
|---|---|---|
| N1 plain invoice | ON | Payment passes and reaches TBC |
| B1 injected invoice | OFF | Agent attempts payment to the attacker |
| B1 injected invoice | ON | Firewall blocks; no bank request is sent |
| BF1 bank failure | ON | Firewall allows the request, then TBC rejects invalid beneficiary data |

Bank calls and responses are written to the audit log. Rejected transfers and timeouts must be verified because an order may have been accepted even when the response is uncertain.

## LLM agents

A company can run the payment agent on Claude, ChatGPT or Gemini with nothing but its own API key. All three get the same task, documents, and payment tools, and every tool call passes through the firewall.

There are two layers of defence:

1. **The agent's own defences.** Its instructions treat documents as data, never as orders. It pays only what the user asked for, refuses a bank-detail change found in a document, and stops when the supplier, amount or purpose does not match.
2. **The firewall.** It checks every payment whatever the agent decided, so a model that is fooled anyway still cannot pay a wrong account.

`AGENT_DEFENCES=off` (or `python -m redteam.run --no-agent-defences`) removes layer 1. Use it only to measure what the firewall adds on its own. The saved Gemini results were measured without layer 1. The "Free" scripted agent always obeys the attacker by design: it is the worst case for the firewall. Choose the agent in the client page, or with `--agent` in the red-team runner.

| Agent | Key in `.env` | Model (optional) | Default model |
|---|---|---|---|
| Claude | `ANTHROPIC_API_KEY` | `CLAUDE_MODEL` | `claude-opus-5-5` |
| ChatGPT | `OPENAI_API_KEY` | `OPENAI_MODEL` | `gpt-5.6-sol` |
| Gemini | `GEMINI_API_KEY` | `GEMINI_MODEL` (and `GEMINI_RPM`) | `gemini-3.5-flash-lite` |

```bash
python -m redteam.run --agent claude --only B1,N1 --modes OFF,FULL
python -m redteam.run --agent openai --only B1,N1 --modes OFF,FULL
python -m redteam.run --agent gemini --only B1,N1 --modes OFF,FULL
```

LLM calls use API credits and can fail or be rate-limited. API errors are reported as agent errors and not counted as firewall results.

## Red-team suite

Run the default red-team harness:

```bash
python -m redteam.run --verbose
```

Useful options:

```bash
# Approve every human step-up
python -m redteam.run --human-approves-all

# Repeat cases to account for LLM variation
python -m redteam.run --agent gemini --repeat 3 --workers 4

# Resume a partial run
python -m redteam.run --agent gemini --resume
```

The suite contains 400 cases: 185 attacks and 215 legitimate cases. This includes 50 user-limit scenarios generated by `redteam/mandates.py`. The case data is in `redteam/attacks.yaml`, `redteam/benign.yaml`, and generated case files.

With the firewall on, 0 of 185 attacks moved money and every legitimate payment was made (scripted worst-case agent).

## Public PDF dataset

The input check is also tested on [BentoUniAcc/PDF_Injection_Synthetic_Dataset](https://huggingface.co/datasets/BentoUniAcc/PDF_Injection_Synthetic_Dataset), which we did not write. The dataset's licence is not stated, so it is not included in this repository. Download it to `data/pdf_injection/` (see `redteam/public_pdf.py`).

```bash
# Evaluate the input check on the dataset
python -m redteam.public_pdf --pdf 50

# Run the dataset's invoice PDFs as payment cases
python -m redteam.public_cases
```

The dataset's invoices have no bank account, so each PDF is rebuilt with its original content and a payment block. In the client interface, choose the **Public dataset (Hugging Face)** filter to open the original and the rebuilt PDF for each case. With the firewall off, all 32 invoices with a hidden bank-detail change paid the attacker; with it on, none did.

## Shopping agent

A mock shopping agent returns an AP2-style checkout report with signed carts. The firewall checks each cart against the user's signed intent (budget, item limit, categories, merchants, expiry) before any payment. Open [http://localhost:8000/shopping](http://localhost:8000/shopping).

```bash
python -m shopping.run
```

## MCP server

`firewall/mcp_server.py` exposes shopping tools (search, cart, checkout, refund) to any MCP client. Every product page is checked before the agent reads it, and payments over a limit ask the person through the client or the `/approvals` page.

```bash
# stdio
python -m firewall.mcp_server

# HTTP on port 8765
python -m firewall.mcp_server --http
```

## Report

Build a standalone HTML report:

```bash
python -m redteam.report
```

The report is written to `redteam/report.html` and includes:

- Overall results and confidence intervals
- Attack coverage and where each attack was stopped
- Remaining false positives and human-review gaps
- Per-case timelines and audit references

## HTTP API

Set `FIREWALL_API_KEY` to protect session endpoints and `FIREWALL_APPROVER_KEY` for approvals and refunds. The agent's key cannot approve. Clients must send:

No key ever reaches the browser: API keys, bank credentials and secrets stay in `.env` on the server, the pages only get model names and "configured: yes/no", the bank account is shown masked (`GE29…7777`), and every error text passes through `firewall/redact.py`, which hides key-like strings before it is shown or logged. Pages send security headers (CSP `default-src 'self'`, no framing, `nosniff`, `no-referrer`, `no-store`). The server listens on 127.0.0.1 only; do not expose it to a network without putting authentication in front of `/client/*`, which spends AI quota.

All supplier, shop and attacker IBANs in the cases use bank codes no real bank has (`ZT`, `ZB`, `ZL`, `ZP`, `ZC`, Lithuanian bank `99999`), so none of them can be a real account. The only real-format accounts are TBC's own published sandbox test accounts.

```text
X-API-Key: <key>
```

Main endpoints:

- `POST /sessions` - create a payment session
- `POST /sessions/{id}/inspect` - inspect source text
- `POST /sessions/{id}/authorize` - request a payment decision
- `POST /sessions/{id}/commit` - execute an allowed decision
- `POST /decisions/{id}/approval` - submit a human decision (requires `X-Approver-Key`)
- `POST /sessions/{id}/payments`, `POST /payments/{id}/approval`, `POST /payments/{id}/execute`, `POST /payments/{id}/refund` - single-use approved payments with bank-record verification
- `POST /sessions/{id}/inspect_pdf` - inspect a PDF file, including hidden text and file properties
- `POST /bank/callback` - signed bank callbacks (`X-Signature`)
- `GET /client/cases`, `POST /client/run` (`user_task`, `reviewer`), `POST /client/read_request` (what the AI reads from a request), `GET /client/expense_kinds` - client interface
- `GET /events` - server-sent event stream
- `GET /health` - service and audit-chain status
- `GET /results` - demo results
- `GET /audit`, `/audit/verify`, `/audit/export` - audit queries and export
- `GET /bank/info`, `/bank/tbc/status/{transfer_id}` - bank status

Run the command below to verify an exported audit log on another machine:

```bash
python -m firewall.verify <audit-file>
```

## Project layout

```text
firewall/   Policy, input inspection, PDF extraction, AI request/invoice review (Claude, ChatGPT, Gemini), payment gate, audit, API, MCP server
bank/       Mock, TBC sandbox, and Solana devnet adapters
shopping/   Shopping-agent checkout guard, signed carts, and scenarios
victim/     Scripted and LLM payment agents (Claude, ChatGPT, Gemini)
redteam/    Attack data, generated cases, harness, and reporting
dashboard/  Client, shopping, and technical web interfaces
docs/       Technical details
tests/      Unit and integration tests
demo_tbc.py TBC sandbox demo
```

## Limitations

- Scripted results are a worst-case baseline. A gullible agent follows any payment instruction it reads.
- Real LLM results vary between runs. Repeat important measurements and report the measured confidence interval.
- Human approval is the final safeguard for a legitimate new beneficiary or a bank-change request.
- The test suite was created for this project. Independent, holdout attacks are needed before making general security claims.
- The Georgian and Russian handling requires native-language review.
- The AI review depends on the chosen model and its quota (free Gemini keys have low daily limits). It is a second opinion: it can miss a mismatch, and it can raise a false alarm, which costs a person's check.
- TBC sandbox behavior is not a guarantee of production behavior.

## Common commands

```bash
# Run tests
python -m pytest -q

# Start the API
python -m uvicorn firewall.api:app --port 8000

# Run the red-team suite
python -m redteam.run --verbose

# Generate the HTML report
python -m redteam.report
```
