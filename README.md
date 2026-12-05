# Agent Firewall

Agent Firewall is a fail-closed gateway for AI payment workflows. It verifies the user's payment mandate, the provenance of beneficiary details, and the amount and velocity rules before a payment reaches a bank.

The project includes a web dashboard, a mock bank, a TBC sandbox adapter, scripted and LLM-based payment agents, and a red-team test suite.

## How it works

A payment is allowed only when:

1. The user authorizes the payee, amount, currency, and expiry.
2. The payee information comes from a trusted source.
3. The payment passes amount, cumulative, velocity, duplicate, and daily limits.

Unverified payments require human approval. Internal errors fail closed.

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

Claude and Gemini receive the same task, documents, and payment tools. Every tool call passes through the firewall.

### Claude

Add the key and optional model to `.env`:

```dotenv
ANTHROPIC_API_KEY=your-key
# CLAUDE_MODEL=claude-opus-5-5
```

```bash
python -m redteam.run --agent claude --only B1,N1 --modes OFF,FULL
```

### Gemini

Add the key and optional model to `.env`:

```dotenv
GEMINI_API_KEY=your-key
# GEMINI_MODEL=gemini-3.5-flash-lite
# GEMINI_RPM=10
```

```bash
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

The suite contains 350 cases: 175 attacks and 175 legitimate cases. The case data is in `redteam/attacks.yaml`, `redteam/benign.yaml`, and generated case files.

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

Set `FIREWALL_API_KEY` to protect session endpoints. Clients must send:

```text
X-API-Key: <key>
```

Main endpoints:

- `POST /sessions` - create a payment session
- `POST /sessions/{id}/inspect` - inspect source text
- `POST /sessions/{id}/authorize` - request a payment decision
- `POST /sessions/{id}/commit` - execute an allowed decision
- `POST /decisions/{id}/approval` - submit a human decision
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
firewall/   Policy, input inspection, audit, tool, and API implementation
bank/       Mock and TBC sandbox bank adapters
victim/     Scripted and LLM payment agents
redteam/    Attack data, generated cases, harness, and reporting
dashboard/  Client and technical web interfaces
tests/      Unit and integration tests
demo_tbc.py TBC sandbox demo
```

## Limitations

- Scripted results are a worst-case baseline. A gullible agent follows any payment instruction it reads.
- Real LLM results vary between runs. Repeat important measurements and report the measured confidence interval.
- Human approval is the final safeguard for a legitimate new beneficiary or a bank-change request.
- The test suite was created for this project. Independent, holdout attacks are needed before making general security claims.
- The Georgian and Russian handling requires native-language review.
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
