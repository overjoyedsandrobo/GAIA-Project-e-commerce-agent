"""Solana Devnet payment adapter: SOL transfers and on-chain Memo "anchors" of firewall verdicts.

    python -m bank.solana_devnet new-wallet          # creates devnet-wallet.json (git-ignored)
    python -m bank.solana_devnet balance
    python -m bank.solana_devnet airdrop 1           # Devnet faucet; if rate-limited use https://faucet.solana.com/
    python -m bank.solana_devnet pay <ADDRESS> 0.01
    python -m bank.solana_devnet anchor              # writes a test Memo

Rules this module enforces on its own (last line of defence, NOT a substitute for the firewall):
- Devnet / localhost only: any RPC URL containing "mainnet" is refused.
- Hard cap per transfer (SOLANA_MAX_SOL, default 1 SOL).
- Only this module loads the keypair. The AI agent never sees the key or this object, only the
  guarded payment tool, so it cannot sign around the firewall.

Config (.env): SOLANA_KEYPAIR_PATH (default devnet-wallet.json), SOLANA_RPC_URL (default Devnet),
SOLANA_MAX_SOL; for SolanaBank (PAYMENT_BANK=solana) also SOLANA_PAYEES_PATH (default bank/solana_payees.json)
and SOLANA_SOL_PER_GEL (default 0.00001). The current `solana` package (0.42) has only the async client, so
this is async; SolanaBank below wraps it in the synchronous bank interface the payment tool uses.
"""
from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import os
import re
import sys
from decimal import ROUND_HALF_UP, Decimal, InvalidOperation
from pathlib import Path

from solders.instruction import AccountMeta, Instruction
from solders.keypair import Keypair
from solders.message import MessageV0
from solders.pubkey import Pubkey
from solders.signature import Signature
from solders.system_program import TransferParams, transfer
from solders.transaction import VersionedTransaction

from .base import PaymentResult

DEVNET_URL = "https://api.devnet.solana.com"
MEMO_PROGRAM = Pubkey.from_string("MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr")
LAMPORTS_PER_SOL = 1_000_000_000
MEMO_MAX_BYTES = 500


def explorer(sig: str, kind: str = "tx") -> str:
    return f"https://explorer.solana.com/{kind}/{sig}?cluster=devnet"


def parse_address(s: str) -> Pubkey:
    """A valid Solana address (base58, 32 bytes) or ValueError. Used for regex candidates too."""
    s = (s or "").strip()
    if not (32 <= len(s) <= 44):
        raise ValueError("not a Solana address (length)")
    try:
        return Pubkey.from_string(s)
    except Exception as exc:  # noqa: BLE001 - solders raises its own types
        raise ValueError(f"not a Solana address: {exc}") from None


def is_address(s: str) -> bool:
    try:
        parse_address(s)
        return True
    except ValueError:
        return False


def parse_amount(sol, max_sol: Decimal) -> int:
    """SOL amount -> lamports; rejects non-numbers, <= 0, more than 9 decimals, above the cap."""
    try:
        d = Decimal(str(sol))
    except InvalidOperation:
        raise ValueError("amount is not a number") from None
    if not d.is_finite() or d <= 0:
        raise ValueError("amount must be positive")
    if d > max_sol:
        raise ValueError(f"amount {d} SOL is above the adapter's hard cap of {max_sol} SOL")
    lamports = d * LAMPORTS_PER_SOL
    if lamports != lamports.to_integral_value():
        raise ValueError("more than 9 decimals")
    return int(lamports)


def memo_instruction(text: str, signer: Pubkey) -> Instruction:
    data = text.encode("utf-8")
    if len(data) > MEMO_MAX_BYTES:
        raise ValueError("memo too long")
    return Instruction(MEMO_PROGRAM, data, [AccountMeta(signer, is_signer=True, is_writable=False)])


def anchor_text(record: dict) -> str:
    """Compact, privacy-safe memo: verdict, codes and a hash of the full record (not the record itself).
    With audit_hash (the hash-chained audit log's hash of this record) the memo commits to the whole log so far."""
    canon = json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)
    h = record.get("audit_hash") or hashlib.sha256(canon.encode()).hexdigest()[:32]
    codes = ",".join(str(c) for c in (record.get("codes") or record.get("reasons") or []))[:200]
    return f"fw:v1:{record.get('verdict', '?')}:{codes}:{record.get('decision_id', '-')}:{h}"


def load_keypair(path: str | os.PathLike) -> Keypair:
    """Solana CLI format: a JSON array of 64 numbers."""
    raw = json.loads(Path(path).read_text())
    return Keypair.from_bytes(bytes(raw))


def create_keypair(path: str | os.PathLike) -> Keypair:
    p = Path(path)
    if p.exists():
        raise FileExistsError(f"{p} exists; not overwriting a wallet")
    kp = Keypair()
    p.write_text(json.dumps(list(bytes(kp))))
    return kp


class SolanaAdapter:
    def __init__(self, keypair_path: str | None = None, rpc_url: str | None = None,
                 max_sol: str | float | None = None, client=None) -> None:
        self.rpc_url = rpc_url or os.environ.get("SOLANA_RPC_URL") or DEVNET_URL
        if "mainnet" in self.rpc_url.lower():
            raise ValueError("mainnet is not allowed: this adapter is for Devnet only")
        self.keypair_path = keypair_path or os.environ.get("SOLANA_KEYPAIR_PATH") or "devnet-wallet.json"
        self.max_sol = Decimal(str(max_sol or os.environ.get("SOLANA_MAX_SOL") or "1"))
        self._kp: Keypair | None = None
        self._client = client          # tests inject a fake

    # key and client are loaded lazily so constructing the adapter never touches the key or network
    @property
    def keypair(self) -> Keypair:
        if self._kp is None:
            self._kp = load_keypair(self.keypair_path)
        return self._kp

    @property
    def address(self) -> str:
        return str(self.keypair.pubkey())

    def client(self):
        if self._client is None:
            from solana.rpc.async_api import AsyncClient
            self._client = AsyncClient(self.rpc_url)
            self._owns_client = True
        return self._client

    async def close(self) -> None:
        if self._client is not None and hasattr(self._client, "close"):
            await self._client.close()

    @contextlib.asynccontextmanager
    async def session(self):
        """A client for one operation: a new one each time (closed afterwards), so concurrent runs on other
        threads and event loops never share one. An injected client (tests) is used as is."""
        if self._client is not None and not getattr(self, "_owns_client", False):
            yield self._client
            return
        from solana.rpc.async_api import AsyncClient
        c = AsyncClient(self.rpc_url)
        try:
            yield c
        finally:
            await c.close()

    async def release(self) -> None:
        """Close and forget a client this adapter created (an injected one is kept). SolanaBank calls this after
        each operation, because every synchronous call runs on its own event loop and a client is tied to one."""
        if getattr(self, "_owns_client", False):
            await self.close()
            self._client, self._owns_client = None, False

    async def balance_sol(self) -> float:
        r = await self.client().get_balance(self.keypair.pubkey())
        return r.value / LAMPORTS_PER_SOL

    async def airdrop(self, sol: float = 1.0) -> dict:
        sig = (await self.client().request_airdrop(self.keypair.pubkey(), int(sol * LAMPORTS_PER_SOL))).value
        await self.client().confirm_transaction(sig)
        return {"signature": str(sig), "explorer": explorer(str(sig))}

    def build(self, instructions: list[Instruction], blockhash) -> VersionedTransaction:
        msg = MessageV0.try_compile(self.keypair.pubkey(), instructions, [], blockhash)
        return VersionedTransaction(msg, [self.keypair])

    async def _send(self, instructions: list[Instruction]) -> str:
        c = self.client()
        bh = (await c.get_latest_blockhash()).value.blockhash
        sig = (await c.send_transaction(self.build(instructions, bh))).value
        await c.confirm_transaction(sig)
        return str(sig)

    def transfer_instructions(self, to: str, amount_sol, memo: str | None = None) -> tuple[list[Instruction], int]:
        dest = parse_address(to)
        lamports = parse_amount(amount_sol, self.max_sol)
        if dest == self.keypair.pubkey():
            raise ValueError("refusing to pay the wallet itself")
        ix = [transfer(TransferParams(from_pubkey=self.keypair.pubkey(), to_pubkey=dest, lamports=lamports))]
        if memo:
            ix.append(memo_instruction(memo[:MEMO_MAX_BYTES], self.keypair.pubkey()))
        return ix, lamports

    async def pay(self, to: str, amount_sol, memo: str | None = None) -> dict:
        ix, lamports = self.transfer_instructions(to, amount_sol, memo)
        sig = await self._send(ix)
        return {"signature": sig, "explorer": explorer(sig), "to": to, "lamports": lamports,
                "sol": lamports / LAMPORTS_PER_SOL}

    async def anchor(self, record: dict) -> dict:
        """Write a firewall verdict to the chain as a Memo (verdict, codes, hash of the full record)."""
        text = anchor_text(record)
        sig = await self._send([memo_instruction(text, self.keypair.pubkey())])
        return {"signature": sig, "explorer": explorer(sig), "memo": text}

    async def status(self, sig: str) -> str:
        r = await self.client().get_signature_statuses([Signature.from_string(sig)], search_transaction_history=True)
        st = r.value[0]
        if st is None:
            return "not found"
        if st.err:
            return f"failed: {st.err}"
        return str(st.confirmation_status).split(".")[-1].lower()


# ---------------------------------------------------------------- SolanaBank: the firewall's bank on Devnet
ROOT = Path(__file__).resolve().parents[1]
PAY_MEMO = re.compile(r"^fw:pay:v1:([A-Za-z0-9_\-]+):([0-9]+(?:\.[0-9]+)?)([A-Z]{3})$")


def pay_memo(decision_id: str | None, amount: float, currency: str) -> str:
    """Memo on every payment: links the transfer to the firewall decision that allowed it."""
    return f"fw:pay:v1:{decision_id or '-'}:{Decimal(str(amount)).normalize():f}{currency}"


def load_payees(path: str | os.PathLike) -> dict[str, str]:
    """The trusted wallet list: {"IBAN": "Solana address"}. Written by the operator, never by the agent.
    Every address is validated and no wallet may belong to two IBANs (lookups map wallets back to IBANs)."""
    from firewall.iban import normalize_iban
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("payee list must be a JSON object {IBAN: address}")
    out = {normalize_iban(k): str(parse_address(v)) for k, v in raw.items() if not str(k).startswith("_")}
    if len(set(out.values())) != len(out):
        raise ValueError("payee list: one wallet is listed for two IBANs")
    return out


class SolanaBank:
    """The synchronous bank interface (bank/base.py) over Solana Devnet.

    The firewall still decides on the IBAN: mandate, provenance and changed-bank-details rules are unchanged.
    This bank then pays the wallet the trusted payee list gives for that IBAN, so the agent can never choose
    a wallet. Amounts are converted at a fixed demo rate (SOLANA_SOL_PER_GEL); Devnet test funds only.

    pay()     refusals before sending -> sent=False; node rejected it -> declined; sent but the outcome is not
              known (timeout, not confirmed) -> uncertain, with the signature so its status can be checked.
    lookup()  reads the transaction back from the chain: payer, receiving wallet, lamports and the memo
              that carries the firewall decision id; PaymentGate.verify() compares it with what was approved.
    There is no refund(): sending SOL back needs the payee's signature, so the gate records a refund request."""

    bank_name = "solana_devnet"

    def __init__(self, adapter: SolanaAdapter | None = None, payees: dict[str, str] | None = None,
                 payees_path: str | None = None, sol_per_gel: str | float | None = None) -> None:
        self.adapter = adapter or SolanaAdapter()
        self.base_url = self.adapter.rpc_url
        self._payees = None if payees is None else {k: str(parse_address(v)) for k, v in payees.items()}
        p = Path(payees_path or os.environ.get("SOLANA_PAYEES_PATH") or "bank/solana_payees.json")
        self.payees_path = p if p.is_absolute() else ROOT / p
        self.rates = {"SOL": Decimal(1),
                      "GEL": Decimal(str(sol_per_gel or os.environ.get("SOLANA_SOL_PER_GEL") or "0.00001"))}
        if any(r <= 0 for r in self.rates.values()):
            raise ValueError("SOLANA_SOL_PER_GEL must be positive")

    # ---- trusted mapping and conversion (all local: an error here means nothing was sent)
    def payees(self) -> dict[str, str]:
        if self._payees is None:
            self._payees = load_payees(self.payees_path)
        return self._payees

    def wallet_for(self, iban: str) -> str:
        w = self.payees().get(iban)
        if w is None:
            raise ValueError(f"IBAN {iban} has no wallet in the trusted payee list")
        return w

    def to_sol(self, amount: float, currency: str) -> Decimal:
        rate = self.rates.get(currency)
        if rate is None:
            raise ValueError(f"no Devnet rate for {currency} (known: {', '.join(sorted(self.rates))})")
        return (Decimal(str(amount)) * rate).quantize(Decimal("0.000000001"), rounding=ROUND_HALF_UP)

    def info(self) -> dict:
        """For the dashboard: set up or not, the PUBLIC address and how many payees have a wallet. No network."""
        try:
            addr, n = self.adapter.address, len(self.payees())
        except (ValueError, OSError) as exc:
            return {"configured": False, "address": None, "payees": 0, "error": _short(exc)}
        return {"configured": n > 0, "address": addr, "payees": n, "explorer": explorer(addr, "address"),
                "error": None if n else "the trusted payee list is empty"}

    def balance_sol(self) -> float:
        async def go():
            async with self.adapter.session() as c:
                return (await c.get_balance(self.adapter.keypair.pubkey())).value / LAMPORTS_PER_SOL
        return self._run(go())

    @staticmethod
    def _run(coro):
        """Run async work from synchronous code; in a worker thread if this thread already has an event loop."""
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return asyncio.run(coro)
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=1) as ex:
            return ex.submit(asyncio.run, coro).result()

    # ---- pay
    def pay(self, call, external_id: str | None = None) -> PaymentResult:
        try:
            to = self.wallet_for(call.iban)
            ix, _ = self.adapter.transfer_instructions(
                to, self.to_sol(call.amount, call.currency), memo=pay_memo(external_id, call.amount, call.currency))
        except (ValueError, OSError) as exc:   # bad config, unknown payee, amount, missing wallet file
            return PaymentResult(ok=False, sent=False, error=f"refused before sending: {exc}")
        return self._run(self._pay(ix))

    async def _pay(self, ix: list[Instruction]) -> PaymentResult:
        from solana.rpc.commitment import Confirmed
        from solana.rpc.core import RPCException, TransactionExpiredBlockheightExceededError
        async with self.adapter.session() as c:
            try:
                bh = (await c.get_latest_blockhash()).value
                tx = self.adapter.build(ix, bh.blockhash)
            except Exception as exc:  # noqa: BLE001 - nothing was sent
                return PaymentResult(ok=False, sent=False, error=f"could not prepare the transaction: {_short(exc)}")
            sig = tx.signatures[0]
            try:
                await c.send_transaction(tx)
            except RPCException as exc:     # rejected by the node's preflight check: not submitted
                return PaymentResult(ok=False, status="REJECTED", error=f"rejected by the Solana node: {_short(exc)}")
            except Exception as exc:  # noqa: BLE001 - may have reached the network
                return PaymentResult(ok=False, uncertain=True, tx_id=str(sig),
                                     error=f"send outcome unknown: {_short(exc)}")
            try:
                resp = await c.confirm_transaction(sig, commitment=Confirmed,
                                                   last_valid_block_height=getattr(bh, "last_valid_block_height", None))
            except TransactionExpiredBlockheightExceededError:
                return PaymentResult(ok=False, tx_id=str(sig), status="EXPIRED",
                                     error="transaction expired without landing")
            except Exception as exc:  # noqa: BLE001
                return PaymentResult(ok=False, uncertain=True, tx_id=str(sig),
                                     error=f"sent but not confirmed: {_short(exc)}")
            st = resp.value[0] if resp is not None and getattr(resp, "value", None) else None
            if st is not None and st.err:
                return PaymentResult(ok=False, tx_id=str(sig), status="FAILED", error=f"failed on chain: {st.err}")
            return PaymentResult(ok=True, tx_id=str(sig), status="CONFIRMED")

    # ---- read back from the chain
    def lookup(self, tx_id: str) -> dict | None:
        """What the chain holds for this transfer, in the shape PaymentGate.verify() compares. None = not found."""
        try:
            data = self._run(self._fetch(tx_id))
        except Exception as exc:  # noqa: BLE001
            return {"status": f"lookup failed: {_short(exc)}", "external_id": "?"}
        return None if data is None else self.read_transfer(data, tx_id)

    async def _fetch(self, tx_id: str) -> dict | None:
        from solana.rpc.commitment import Confirmed
        async with self.adapter.session() as c:
            r = await c.get_transaction(Signature.from_string(tx_id), encoding="jsonParsed",
                                        commitment=Confirmed, max_supported_transaction_version=0)
            return None if r.value is None else json.loads(r.value.to_json())

    def read_transfer(self, data: dict, tx_id: str) -> dict:
        """jsonParsed transaction -> {iban, amount, currency, external_id, status, ...}. Anything unexpected makes a
        field that cannot match ("?"), so verification fails instead of passing on missing data."""
        meta = data.get("meta") or {}
        instrs = ((data.get("transaction") or {}).get("message") or {}).get("instructions") or []
        transfers = [i["parsed"]["info"] for i in instrs if i.get("program") == "system"
                     and isinstance(i.get("parsed"), dict) and i["parsed"].get("type") == "transfer"]
        memos = [i["parsed"] for i in instrs if i.get("programId") == str(MEMO_PROGRAM) and isinstance(i.get("parsed"), str)]
        out = {"tx_id": tx_id, "explorer": explorer(tx_id), "slot": data.get("slot"), "iban": "?", "amount": None,
               "currency": "?", "external_id": "?"}
        if meta.get("err") is not None:
            return {**out, "status": f"failed on chain: {meta['err']}"}
        if len(transfers) != 1 or len(memos) != 1 or not (m := PAY_MEMO.match(memos[0])):
            return {**out, "status": "not a firewall payment (expects one transfer and one fw:pay memo)"}
        t = transfers[0]
        if t.get("source") != self.adapter.address:
            return {**out, "status": "not paid from this firewall's wallet"}
        did, _, cur = m.groups()
        by_wallet = {w: i for i, w in self.payees().items()}
        lamports = int(t.get("lamports", 0))
        rate = self.rates.get(cur)
        return {**out, "status": "CONFIRMED", "to": t.get("destination"), "lamports": lamports,
                "iban": by_wallet.get(t.get("destination"), f"unlisted wallet {t.get('destination')}"),
                "amount": None if rate is None else float(Decimal(lamports) / LAMPORTS_PER_SOL / rate),
                "currency": cur if rate is not None else "?", "external_id": did}


def _short(exc: Exception) -> str:
    return f"{type(exc).__name__}: {str(exc)[:160]}".rstrip(": ")


# ---------------------------------------------------------------- VerdictAnchor: every decision on chain
ANCHOR_TYPES = frozenset({"payment_decision", "cart_decision", "step_up_resolved"})


def anchor_record(rec: dict) -> dict:
    """Audit record -> the fields anchor_text() writes. No IBANs, amounts, names or document text."""
    p = rec.get("payload") or {}
    if rec.get("type") == "step_up_resolved":
        verdict, codes = ("APPROVED" if p.get("approved") else "REJECTED"), [f"by:{p.get('by', '?')}"]
    else:
        verdict, codes = p.get("verdict", "?"), [r.get("code", "?") for r in p.get("reasons") or []]
    return {"verdict": verdict, "codes": codes, "decision_id": p.get("decision_id", "-"),
            "audit_hash": rec.get("hash")}


class VerdictAnchor:
    """Writes every firewall decision to Solana Devnet as a Memo, from a background thread.

    Attach it to an AuditLog (audit.listeners). It only queues records, so a decision is never slowed down,
    changed or stopped by Solana: the result is logged afterwards as verdict_anchored (signature, Explorer link)
    or anchor_failed. Blocked attacks get an on-chain record too. Switch on with SOLANA_ANCHOR=on."""

    def __init__(self, audit, adapter: SolanaAdapter | None = None) -> None:
        import queue
        import threading
        self.audit, self.adapter = audit, adapter or SolanaAdapter()
        self._q: queue.Queue = queue.Queue()
        self._thread = threading.Thread(target=self._work, name="solana-anchor", daemon=True)
        self._thread.start()

    def __call__(self, rec: dict) -> None:
        if rec.get("type") in ANCHOR_TYPES:
            self._q.put(rec)

    def flush(self, timeout: float = 120.0) -> bool:
        """Wait until everything queued so far is anchored (or failed). False on timeout."""
        import time
        end = time.monotonic() + timeout
        while self._q.unfinished_tasks and time.monotonic() < end:
            time.sleep(0.05)
        return not self._q.unfinished_tasks

    def _work(self) -> None:
        while True:
            rec = self._q.get()
            p = rec.get("payload") or {}
            base = {"session_id": p.get("session_id"), "decision_id": p.get("decision_id"),
                    "anchored_type": rec.get("type"), "audit_seq": rec.get("seq"), "audit_hash": rec.get("hash")}
            try:
                out = asyncio.run(self._send(anchor_text(anchor_record(rec))))
                self.audit.append("verdict_anchored", {**base, **out})
            except Exception as exc:  # noqa: BLE001 - logged, never raised into the payment flow
                try:
                    self.audit.append("anchor_failed", {**base, "error": _short(exc)})
                except Exception:  # noqa: BLE001
                    pass
            finally:
                self._q.task_done()

    async def _send(self, text: str) -> dict:
        from solana.rpc.commitment import Confirmed
        async with self.adapter.session() as c:
            bh = (await c.get_latest_blockhash()).value
            tx = self.adapter.build([memo_instruction(text, self.adapter.keypair.pubkey())], bh.blockhash)
            await c.send_transaction(tx)
            sig = tx.signatures[0]
            resp = await c.confirm_transaction(sig, commitment=Confirmed,
                                               last_valid_block_height=getattr(bh, "last_valid_block_height", None))
            st = resp.value[0] if resp is not None and getattr(resp, "value", None) else None
            if st is not None and st.err:
                raise RuntimeError(f"memo failed on chain: {st.err}")
            return {"signature": str(sig), "explorer": explorer(str(sig)), "memo": text}


def attach_anchor(audit, adapter: SolanaAdapter | None = None, force: bool = False) -> VerdictAnchor | None:
    """Attach a VerdictAnchor to this audit log when SOLANA_ANCHOR=on (or force). Returns it, or None."""
    if not force and os.environ.get("SOLANA_ANCHOR", "off").strip().lower() not in ("on", "1", "true", "yes"):
        return None
    anchor = VerdictAnchor(audit, adapter)
    audit.listeners.append(anchor)
    return anchor


# ---------------------------------------------------------------- CLI (step 1-4 of the integration)
async def _cli(argv: list[str]) -> int:
    from firewall.env import load_dotenv
    load_dotenv()
    cmd = argv[0] if argv else "balance"
    if cmd == "new-wallet":
        path = argv[1] if len(argv) > 1 else (os.environ.get("SOLANA_KEYPAIR_PATH") or "devnet-wallet.json")
        kp = create_keypair(path)
        print(f"created {path} (keep it secret; it is git-ignored)\naddress: {kp.pubkey()}")
        return 0
    ad = SolanaAdapter()
    try:
        print("wallet:", ad.address, "| rpc:", ad.rpc_url)
        if cmd == "balance":
            print("balance:", await ad.balance_sol(), "SOL")
        elif cmd == "airdrop":
            try:
                print(await ad.airdrop(float(argv[1]) if len(argv) > 1 else 1.0))
            except Exception as exc:  # noqa: BLE001 - the public Devnet RPC faucet is closed (HTTP 410)
                print(f"airdrop refused ({type(exc).__name__}). The public Devnet RPC faucet is closed: open "
                      f"https://faucet.solana.com/ , paste {ad.address} , pick Devnet, then run: balance")
                return 1
            print("balance:", await ad.balance_sol(), "SOL")
        elif cmd == "pay":
            print(await ad.pay(argv[1], argv[2], memo=argv[3] if len(argv) > 3 else None))
        elif cmd == "anchor":
            print(await ad.anchor({"verdict": "BLOCK", "codes": ["TEST"], "decision_id": "d_test"}))
        elif cmd == "status":
            print(await ad.status(argv[1]))
        else:
            print(__doc__)
            return 2
    finally:
        await ad.close()
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(_cli(sys.argv[1:])))
