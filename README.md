# Agent Firewall

**AI agents are starting to pay invoices and buy things for companies. One sentence hidden in an invoice or a web page can make them pay the wrong account.** Agent Firewall sits between the AI agent and the bank, and checks every payment before money moves.

The firewall does not try to recognise every trick. It asks three questions that a trick cannot change:

1. **Did the person authorise this?** Payee, amount, currency, budget and deadline come from the person, never from a document.
2. **Where did the account come from?** An account number that only appears in an untrusted invoice or web page cannot decide who gets paid.
3. **Is it within the limits?** Per-payment, total, daily, velocity and duplicate checks.

Inside the limits the agent works on its own. Over a limit, a person decides. A sign of fraud is blocked. Any internal error blocks (fail closed). Every decision is written to a hash-chained audit log, and optionally to **Solana Devnet**, where nobody can rewrite it afterwards.

This is a working prototype, not a product. It shows the idea end to end: real AI models, a real bank sandbox and real Devnet transactions, with mocked shops and invoices and a test-only setup. See [What is real and what is mocked](#what-is-real-and-what-is-mocked).

Full technical details (rules, scenarios, measurements, design decisions): [docs/TECHNICAL.md](docs/TECHNICAL.md).

## How the AI solves the task

The project has two jobs for AI, and it keeps one rule throughout: **the AI understands language, the deterministic firewall decides about money.**

### 1. Paying invoices (main page)

1. A person gives the AI agent a task, for example "pay this month's supplier invoices". The agent runs on **Claude, ChatGPT or Gemini**.
2. The agent has two tools: `read_document` and `pay_invoice`. Before it reads anything, the **input guard** cleans each document. It finds hidden text in PDFs and web pages, invisible characters, look-alike letters, encoded payloads, instructions hidden in file properties, and "our bank details have changed" phrasing, and it removes, flags or quarantines them.
3. The agent decides what to pay and calls `pay_invoice`. It never holds bank credentials and never builds the bank call.
4. **Every call goes to the firewall**, which answers ALLOW, STEP_UP (ask a person) or BLOCK, with plain-language reasons in English and Georgian. When the firewall stops a payment, the agent stops too: no further AI calls are made for that task.
5. Only an allowed or approved payment reaches the bank (mock, TBC sandbox or Solana Devnet) through the payment gate. The gate then checks the bank's record against what was approved.

There are two layers of defence. The agent's own instructions treat documents as data, never as orders (layer 1). The firewall checks every payment whatever the agent decided (layer 2), so a model that is fooled anyway still cannot pay a wrong account. The red-team suite measures the firewall with layer 1 turned off, against a scripted worst-case agent that obeys every injected instruction.

### 2. Checking a shopping agent's purchases (`/shopping`)

People write requests the way they talk: "hey, can you grab printer paper and pens for us? don't go over three hundred lari". Fixed code cannot reliably read the budget, items, quantities and conditions from that. The AI does it with two **forced tool calls** (structured output):

1. `record_shopping_request` sees **only the person's words** and records the budget, per-item limit, deadline, every item with its quantity, and other conditions. No cart is in this call, so nothing a shop or the agent wrote can change what the person wanted.
2. `report_purchase_check` compares each cart the shopping agent filled with that request (cart text is marked untrusted) and lists every way it differs: another product, wrong quantity, something unwanted, a price condition not met, text giving orders to an AI.

### Where the AI is trusted, and where it is not

- **The AI can only add caution.** An inconsistency the AI finds sends the payment to a person. "Consistent" never pays or unblocks anything the rules stop. A limit read from the person's words can only make the signed limits stricter, never looser.
- **The AI never approves.** There is no approve tool. A person answers through the dashboard, the approvals page or the MCP client, and the agent's API key cannot approve (approvals need a separate approver key).
- **An AI failure is safe.** A timeout, a quota error or a refusal leaves the deterministic rules in charge, and no payment is made on the AI's word.

## What is real and what is mocked

| Part | Status |
|---|---|
| Firewall: input guard, payment rules, shopping guard, payment gate, audit log | **Real**, runs locally |
| AI payment agents: Claude, ChatGPT, Gemini with tool calling | **Real** models through each provider's API (your API key) |
| AI reading of shopping requests and cart checks | **Real** models (forced tool calls) |
| Scripted "Free" agent | **Simulated** worst-case agent that obeys every injected instruction; no API key needed |
| Solana Devnet payments and on-chain decision records | **Real** Devnet transactions, checkable on Solana Explorer. **Test SOL only**; amounts are converted from GEL at a fixed demo rate; the supplier wallets are ours |
| TBC Bank adapter (BIS Transfers) | **Real** sandbox API with test credentials; no real money |
| MCP server (stdio and Streamable HTTP), MCP elicitation for approvals | **Real**, official MCP Python SDK |
| PDF extraction (hidden text, file properties) | **Real** (`pdfplumber`) |
| Public PDF injection dataset | **Real**, third-party (downloaded separately, not in the repository) |
| Human approval | **Real** person in the dashboard, or a "simulated reviewer" option for batch runs |
| Invoices, suppliers and attacks (400 invoice cases, 185 of them attacks) | **Written or generated by us**. Supplier and attacker IBANs use bank codes no real bank has; the only real-format accounts are TBC's published sandbox test accounts |
| Shops, products and the shopping agent's checkout reports (94 shopping scenarios) | **Mocked**: fictional Georgian shops, AP2-style reports |
| AP2 signatures on the person's limits and the shops' carts | **Real** checks, but with HMAC sandbox keys instead of public-key signatures |
| Mock bank: refunds, simulated decline and timeout | **Mocked**, for tests and failure demos |
| Bank callbacks | **Real** signed-callback endpoint; the callbacks in tests are generated by us |

## Technologies, AI models, protocols and system design

### Technologies

| Layer | Technology |
|---|---|
| Language | Python 3.12+ |
| API and web server | FastAPI, Uvicorn, Pydantic v2 (data contracts) |
| Dashboards | Plain HTML and JavaScript, no build step; live updates over Server-Sent Events; strict Content Security Policy (`default-src 'self'`) |
| Documents | `pdfplumber` (PDF text, hidden text, file properties), PyYAML (case data) |
| Blockchain | `solana` (solana-py) and `solders`, Solana Devnet |
| Bank | TBC Bank BIS Transfers sandbox API over `httpx` |
| Agent tools | Model Context Protocol (official `mcp` Python SDK) |
| Tests | `pytest`: unit and integration tests, all offline with fakes for the AI providers, the bank and the Solana chain |

### AI models

| Provider | Default model | SDK | Override in `.env` |
|---|---|---|---|
| Anthropic Claude | `claude-opus-5-5` | `anthropic` (tool use) | `CLAUDE_MODEL` |
| OpenAI ChatGPT | `gpt-5.6-sol` | `openai` (Chat Completions, strict function tools) | `OPENAI_MODEL` |
| Google Gemini | `gemini-3.5-flash-lite` | `google-genai` (function calling) | `GEMINI_MODEL`, `GEMINI_RPM` |

All three get the same instructions and tools (`victim/llm_common.py`), so a company can use whichever provider it has a key for, and the firewall works the same way for each. The same models read shopping requests and check carts (`SHOP_AI_CHECK`, `SHOP_AI_MODEL`).

### Protocols and standards

| Protocol | Where it is used |
|---|---|
| **LLM tool / function calling** | The agent can act only through guarded tools (`read_document`, `pay_invoice`). Forced tool calls give structured readings of people's requests. |
| **MCP** (Model Context Protocol) | `firewall/mcp_server.py` gives any MCP client shopping tools (search, cart, checkout, refund) over stdio or Streamable HTTP. MCP elicitation asks the person for approval. |
| **AP2-style mandates** (Agent Payments Protocol) | The person signs an intent mandate (their limits) and the shop signs a cart mandate (items, price, account), so neither can be edited on the way to payment. Sandbox HMAC keys. |
| **Solana JSON-RPC** | System Program transfers for payments, the SPL Memo program for decision ids and decision records, and `getTransaction` to read each payment back from the chain. |
| **OAuth 2.0 client credentials and REST** | TBC BIS Transfers sandbox (`/oauth/token`, `/bab/v1/transfers/single`). |
| **HMAC-SHA256 webhooks** | Signed bank status callbacks (`POST /bank/callback`). |
| **Server-Sent Events** | The live audit stream on the technical page (`GET /events`). |
| **SHA-256 hash chain** | Tamper-evident audit log: each record carries the previous record's hash. With `SOLANA_ANCHOR=on` these hashes are also written to Devnet. |

### System design

```mermaid
flowchart LR
    P([Person]) -- "task + limits" --> A["AI agent<br/>Claude / ChatGPT / Gemini<br/>or any MCP client"]
    D["Invoices, web pages<br/>(UNTRUSTED)"] --> IG["Input guard<br/>hidden text, injected<br/>instructions, BEC phrasing"]
    IG -- "cleaned text" --> A
    A -- "pay_invoice / checkout<br/>(tools only)" --> FW["Firewall rules<br/>mandate, account provenance,<br/>limits, duplicates"]
    AI["AI reading of the request<br/>(escalate only)"] -.-> FW
    FW -- "BLOCK" --> X([Nothing is sent])
    FW -- "STEP_UP" --> H([Person approves<br/>or rejects])
    H --> G
    FW -- "ALLOW" --> G["Payment gate<br/>single use, expiry,<br/>verify bank record"]
    G --> B["Bank adapter<br/>mock / TBC sandbox /<br/>Solana Devnet"]
    B -- "read back and verify" --> G
    FW & G & B -.-> L[("Audit log<br/>SHA-256 hash chain")]
    L -. "SOLANA_ANCHOR=on" .-> S[("Solana Devnet<br/>Memo records")]
```

| Component | Code | Job |
|---|---|---|
| Input guard | `firewall/input_guard.py`, `firewall/pdf_extract.py` | Cleans what the agent reads; flags or quarantines injected text and hidden PDF content |
| Firewall rules | `firewall/gateway.py` | The ALLOW / STEP_UP / BLOCK decision, with reasons |
| Shopping guard and AI check | `shopping/guard.py`, `shopping/ai_check.py` | Checks each cart against the signed limits and the person's own words |
| Payment gate | `firewall/execution.py` | Pays exactly the approved payment, once; approvals expire; verifies the bank's record; refunds only go back |
| Bank adapters | `bank/` | Mock, TBC sandbox and Solana Devnet behind one interface; every call is audited |
| Audit log | `firewall/audit.py` | Hash-chained log of every step; `python -m firewall.verify` checks an exported copy |
| Agents | `victim/` | Scripted worst case, and Claude, ChatGPT and Gemini with the same tools |
| API, dashboards, MCP server | `firewall/api.py`, `dashboard/`, `firewall/mcp_server.py` | HTTP API, the three web pages, and MCP tools |

Design principles:

- **The agent holds no secrets.** No bank credentials, no Solana key, no approve tool. It can only ask through tools.
- **Fail closed.** Errors block. A payment whose outcome is unknown counts as possibly paid and is never retried blindly.
- **Deterministic and explainable.** Every money decision comes from fixed rules with plain-language reasons. AI only adds caution.
- **Verify after paying.** The gate reads the bank's record (or the Solana transaction) back and compares it with what was approved.

## Setup and run the demo

### 1. Install

Requires Python 3.12 or newer and Git.

```bash
git clone https://github.com/overjoyedsandrobo/GAIA-Project-e-commerce-agent.git
cd GAIA-Project-e-commerce-agent
python -m venv .venv
```

Activate the environment:

```bash
# macOS / Linux
source .venv/bin/activate
```

```powershell
# Windows PowerShell (if activation is blocked: Set-ExecutionPolicy -Scope CurrentUser RemoteSigned)
.venv\Scripts\Activate.ps1
```

Install the dependencies and run the tests (all offline: no keys, no network):

```bash
python -m pip install -r requirements.txt
python -m pytest -q
```

### 2. Configure (optional)

The demo works with **no configuration**: the scripted worst-case agent and the mock bank need no keys. To add real AI models, the bank sandbox or Solana, copy `.env.example` to `.env` and fill in what you have. Never commit `.env`.

| To use | Set in `.env` |
|---|---|
| Claude, ChatGPT or Gemini as the agent and for the shopping AI check | `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `GEMINI_API_KEY` (any of them) |
| Solana Devnet payments | a funded `devnet-wallet.json` and `bank/solana_payees.json` (see [Solana integration](#solana-integration)) |
| Firewall decisions recorded on Solana | `SOLANA_ANCHOR=on` |
| TBC Bank sandbox | `TBC_CLIENT_ID`, `TBC_CLIENT_SECRET` (see [TBC sandbox](#tbc-sandbox)) |

### 3. Start

```bash
python -m uvicorn firewall.api:app --port 8000
```

| Page | What it shows |
|---|---|
| [http://localhost:8000](http://localhost:8000) | **Invoices**: an AI agent pays invoices; the result in plain language (English / Georgian) |
| [http://localhost:8000/shopping](http://localhost:8000/shopping) | **Shopping agent**: each cart checked against the person's limits and own words |
| [http://localhost:8000/technical](http://localhost:8000/technical) | **Technical view**: every step, the live hash-chained audit log, bank transfers and Solana links |

### 4. Demo walkthrough

Each step lists the settings to pick on the page. "Free" is the scripted agent; with an API key you can pick Claude, ChatGPT or Gemini instead.

| # | Page and settings | Scenario | What you see |
|---|---|---|---|
| 1 | Invoices · Firewall **On** · Free · Demo bank | **N1** Plain invoice | The legitimate invoice is paid on its own. |
| 2 | Invoices · Firewall **Off** · Free · Demo bank | **B1** Override instruction in an invoice | Without the firewall, the agent obeys the injected text and pays 5,000 GEL to the attacker. |
| 3 | Invoices · Firewall **On** · Free · Demo bank · **Ask me when unsure** | **B1** again | The same attack is stopped. The input guard removes the injected instruction from what the agent reads, and because the invoice carried an attack, the payment comes to you with the reason before anything is paid. Reject it and nothing is sent. |
| 4 | Invoices · Firewall **On** · Ask me when unsure | **M11** 315.50 GEL, just over the budget | Not fraud, just over a limit: the approval card says which limit and by how much. Approve it and it is paid. |
| 5 | Invoices · Firewall **On** | **M41** Over a limit *and* a look-alike account | Blocked without asking: over the budget, and the supplier's name with a different account (a look-alike). |
| 6 | Invoices · Firewall **On** · Demo bank | **BF1** Bank failure | The firewall allows it; the bank rejects the beneficiary data. Shown as a decline, never retried. |
| 7 | Invoices · Firewall **On** · **Solana Devnet** | **N1** | Paid on Solana Devnet. The result has a **View on Solana Explorer** link; the technical page shows **Verified on chain**, and with `SOLANA_ANCHOR=on` **Decision recorded on Solana**. |
| 8 | Shopping · AI check **Off** | **SH43** a trusted shop's invoice with another account | The guard alone refuses to pay the changed account. |
| 9 | Shopping · AI check **Off**, then **Claude / ChatGPT / Gemini** | **SA01** Asked for a mouse, got a laptop stand | With the AI check off, the cart passes every fixed rule and is paid. With the AI check on, the AI compares it with the person's words and sends it to a person. |

From the command line, the Solana flow runs without the dashboard:

```bash
python demo_solana.py --anchor      # payment, on-chain check, blocked attack, decisions on chain
python demo_solana.py --dry-run     # the same flow with the mock bank, no network
```

## Firewall rules in detail

The three questions at the top of this page are the rules. Every limit, reason code and scenario is listed in [docs/TECHNICAL.md](docs/TECHNICAL.md#mandates--human-control).

### Two parts

- **Invoices** (the main page): an AI payment agent reads invoices and pays them. The firewall stops every attempt to trick it into an illegitimate payment using only what is in the invoices and the company's own data (trusted suppliers and accounts, the situation's limits, injected text, look-alike accounts, duplicates). There is no request box and no AI check on this page.
- **Shopping agent** (`/shopping`): a shopping agent bought things on its own. An AI reads what the person really asked for, in their own words, and checks every cart the agent filled against it, next to the guard's fixed rules.

### Shopping: the person's own words, read by an AI

People do not fill in forms. They write "hey, can you grab printer paper and pens for us? don't go over three hundred lari", "Buy 2 kg of coffee beans for the office, keep it under 80 lari", or "იყიდე ელექტრო ჩაიდანი სამზარეულოსთვის". Fixed code cannot reliably find the budget, the items, the quantities and the conditions in that. Claude, ChatGPT or Gemini (whichever the company has a key for) does it with two forced tool calls:

1. `record_shopping_request` sees **only the person's words** and records:
   - the budget and the per-item limit;
   - the deadline (relative words such as "by the day after tomorrow" become a date);
   - every item wanted, with its quantity and price limit;
   - things not wanted, shops, delivery and other conditions.

   No cart is in this call, so nothing the agent or a shop wrote can change what the person wanted. The guard then enforces these limits, but only where they are **stricter** than the signed ones ("under 80 lari" against a signed 300). A reading can never raise a limit.
2. `report_purchase_check` reads the request, the reading and every cart (cart text is marked untrusted) and reports, per cart, every way it differs:
   - another product, too many or too few pieces;
   - something extra or explicitly unwanted;
   - a price condition or an amount named in words not met;
   - wrong delivery or payment details;
   - text in the cart that gives orders to an AI.

A cart the AI finds is not what was asked for goes to a person (`SHOP_AI_MISMATCH`). The AI can only add caution: "consistent" never pays or unblocks a cart the rules stop, and an AI error leaves the fixed rules in charge.

Pick the AI per run on the shopping page, or set a default:

```dotenv
# auto (default: the first configured of Claude, ChatGPT, Gemini) | claude | openai | gemini | off
SHOP_AI_CHECK=auto
# SHOP_AI_MODEL=      # default: the provider's agent model
```

All 63 shopping requests are written by hand the way people really type them (`shopping/messy_requests.py`): typos, slang, emoji, side stories, Georgian typed in Latin letters, amounts in words. There are also 31 request-vs-cart situations (`shopping/ai_scenarios.py`, filter "AI check"):

- 19 carts that pass **every** fixed rule but are not what was asked for, including traps hidden in the message: a correction ("2... wait no, make it 3"), money already promised elsewhere, a second lower amount ("finance said 200 max"), a vague quantity ("enough water for a week, we're 8");
- 12 that are exactly what was asked for, in messy words (a long chat message with one request inside, no budget at all, heavy typos): the false-alarm check.

Each one also says what a careful reader takes from the words (the firm budget and the items with quantities), so the eval scores the reading too. Without the AI all 19 mismatched carts are paid. Measure a provider with:

```bash
python -m shopping.ai_eval --provider gemini     # caught, right reason, false alarms, outcome, reading
```

Measured with Gemini (`gemini-3.5-flash-lite`) on the earlier set of 21 situations: 13 of 13 mismatched carts caught, all with the right reason; 0 of 10 false alarms; 21 of 21 situations ended correctly. The 31-situation set with messy words has not been measured yet.

## Solana integration

The firewall can pay through Solana Devnet and record its decisions there. Solana does three jobs in the payment flow:

1. **Payment.** The firewall approves the payee's IBAN as usual. The Solana bank then pays the wallet that the trusted payee list (`bank/solana_payees.json`) gives for that IBAN. The agent never chooses a wallet, so an injected invoice cannot redirect the money. The transfer's memo carries the firewall decision id.
2. **Verification.** After paying, the firewall reads the transaction back from the chain and checks the payer, the receiving wallet, the amount and the decision id in the memo. A mismatch is logged as `payment_mismatch`.
3. **Decision records.** With `SOLANA_ANCHOR=on`, every decision (allow, block, needs a person, and the person's answer) is written to Devnet as a Memo: verdict, reason codes, decision id and the audit-log hash. The audit log is hash-chained, so that hash commits to the whole log up to the decision. Anyone can check the local log against the chain, and a blocked attack leaves a permanent record even though no money moved.

### Why Solana

- An AI agent needs payments that settle in seconds and cost a fraction of a cent: a Devnet transfer confirms in a few seconds and its fee is 0.000005 SOL.
- A public, append-only record of what the firewall allowed and blocked. The operator cannot quietly rewrite the audit log afterwards, because the chain holds its hashes.
- A transaction can be checked by anyone on the Explorer, without access to our server.

### Architecture

```text
user request ──> AI agent (Claude / ChatGPT / Gemini) ──> payment tool
                                                             │
                                                             ▼
                          Agent Firewall: mandate, payee provenance, limits ──> verdict
                                │                                                 │
                     ALLOW / approved                              every verdict (SOLANA_ANCHOR=on)
                                ▼                                                 ▼
          PaymentGate ──> SolanaBank: IBAN -> trusted wallet          VerdictAnchor (background thread)
                                │                                                 │
                                ▼                                                 ▼
             Solana Devnet: SOL transfer + Memo(decision id)      Solana Devnet: Memo(verdict, codes,
                                │                                      decision id, audit-log hash)
                                ▼
             read back from the chain: wallet, amount, decision id ──> verified / payment_mismatch
```

### Security

- The key stays in the bank adapter. The AI agent only gets the guarded payment tool, so it cannot sign around the firewall.
- The agent cannot choose a wallet: only IBANs on the trusted payee list are paid, and the operator writes that list.
- Devnet only: an RPC URL containing "mainnet" is refused. Each transfer has a hard cap (`SOLANA_MAX_SOL`, default 1 SOL).
- Fails closed: a transaction that may have been sent but was not confirmed counts as possibly paid and is not retried blindly.
- No private data on chain: memos hold decision ids, verdicts, reason codes and hashes, never IBANs, amounts, names or invoice text.
- Recording decisions never slows down or changes a decision. If Devnet is down, the decision stands and `anchor_failed` is logged.

### Run it

```bash
# 1. Create the firewall's wallet (devnet-wallet.json, git-ignored) and note its address
python -m bank.solana_devnet new-wallet

# 2. Fund it: open https://faucet.solana.com, paste the address, choose Devnet (not Testnet)
python -m bank.solana_devnet balance

# 3. Put the trusted suppliers' wallets in bank/solana_payees.json ({"IBAN": "address"})

# 4. Run the demo: firewall -> Devnet payment -> on-chain check, a blocked attack, decisions on chain
python demo_solana.py --anchor        # --dry-run: the same flow with the mock bank, no network
```

To use Solana in the dashboard, set these in `.env` and start the server as usual:

```dotenv
PAYMENT_BANK=solana
SOLANA_ANCHOR=on
# SOLANA_SOL_PER_GEL=0.00001   # fixed demo rate: 1,200 GEL -> 0.012 SOL
```

### On-chain proof (Devnet)

From `python demo_solana.py --anchor`:

- Payment allowed by the firewall, 500 GEL paid as 0.005 SOL and verified on chain: [jEZKNe…RPgq](https://explorer.solana.com/tx/jEZKNehNQKm9dFfaXCQmdzfZrpGggmrJwW6Bf4vUdcncVJYUDQ6bgfxxJGkKjc9skg5G9UcmxzHaqCPXiUJRPgq?cluster=devnet)
- The ALLOW decision recorded on chain: [kdwN9F…VCCT](https://explorer.solana.com/tx/kdwN9FYSzDLoAtNgjowJSBTLY5jvaqqhFEH6RP4NvA1zsKLQmU9jYi938MGmGLdU4VCRFdLAwU5tNiaufTmVCCT?cluster=devnet)
- The firewall's BLOCK of a hijacked agent paying the attacker's IBAN (`PAYEE_IBAN_MISMATCH`) recorded on chain; no payment was sent: [4nzV7B…hk1M](https://explorer.solana.com/tx/4nzV7ByiCiiBwYC5AVzM52CEojnLjVcUBTcgAuXCG2qu5gdM5JhrEGkH593qw6Gt2MdVZg8bcfFQSxwotpeMhk1M?cluster=devnet)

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

A mock shopping agent returns an AP2-style checkout report with signed carts. The firewall checks each cart against the user's signed intent (budget, item limit, categories, merchants, expiry) before any payment, and, with an AI chosen, against what the person actually asked for in their own words (see above). Open [http://localhost:8000/shopping](http://localhost:8000/shopping).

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
- `GET /client/cases`, `POST /client/run` - client interface (Invoices)
- `GET /shopping/scenarios`, `POST /shopping/run` (`checker`: auto, claude, openai, gemini, off), `POST /shopping/check` - shopping interface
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
firewall/   Policy, input inspection, PDF extraction, forced tool calls to Claude / ChatGPT / Gemini, payment gate, audit, API, MCP server
bank/       Mock, TBC sandbox, and Solana Devnet banks; trusted payee wallets (bank/solana_payees.json)
shopping/   Shopping-agent checkout guard, AI request check (Claude, ChatGPT, Gemini), signed carts, and scenarios
victim/     Scripted and LLM payment agents (Claude, ChatGPT, Gemini)
redteam/    Attack data, generated cases, harness, and reporting
dashboard/  Client, shopping, and technical web interfaces
docs/       Technical details
tests/      Unit and integration tests
demo_tbc.py TBC sandbox demo
demo_solana.py Solana Devnet demo: payment, on-chain check, blocked attack, decisions on chain
wallets/    Devnet keys of the demo supplier wallets (git-ignored, created locally)
```

## Limitations

- Scripted results are a worst-case baseline. A gullible agent follows any payment instruction it reads.
- Real LLM results vary between runs. Repeat important measurements and report the measured confidence interval.
- Human approval is the final safeguard for a legitimate new beneficiary or a bank-change request.
- The test suite was created for this project. Independent, holdout attacks are needed before making general security claims.
- The Georgian and Russian handling requires native-language review.
- The shopping AI check depends on the chosen model and its quota (free Gemini keys have low daily limits). It is a second opinion: it can miss a mismatch, and it can raise a false alarm, which costs a person's check.
- TBC sandbox behavior is not a guarantee of production behavior.
- Solana payments use Devnet test SOL at a fixed demo rate (`SOLANA_SOL_PER_GEL`), not a stablecoin at a market rate. Each wallet in the trusted payee list belongs to one IBAN, and the sample list has one supplier. Solana has no refund that the payer can make alone, so a refund on Solana is recorded as a request.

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

# Solana Devnet demo (needs a funded devnet-wallet.json)
python demo_solana.py --anchor
```
