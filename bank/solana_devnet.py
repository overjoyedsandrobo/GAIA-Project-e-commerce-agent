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
SOLANA_MAX_SOL. The current `solana` package (0.42) has only the async client, so this is async;
SolanaBank below wraps it in the synchronous bank interface the payment tool uses.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
import sys
from decimal import Decimal, InvalidOperation
from pathlib import Path

from solders.instruction import AccountMeta, Instruction
from solders.keypair import Keypair
from solders.message import MessageV0
from solders.pubkey import Pubkey
from solders.signature import Signature
from solders.system_program import TransferParams, transfer
from solders.transaction import VersionedTransaction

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
    """Compact, privacy-safe memo: verdict, codes and a hash of the full record (not the record itself)."""
    canon = json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)
    h = hashlib.sha256(canon.encode()).hexdigest()[:32]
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
        return self._client

    async def close(self) -> None:
        if self._client is not None and hasattr(self._client, "close"):
            await self._client.close()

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
