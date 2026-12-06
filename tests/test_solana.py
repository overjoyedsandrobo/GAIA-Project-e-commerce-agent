"""Solana Devnet adapter, offline: validation, signing, memo anchors, safety rails. No network."""
import asyncio
from decimal import Decimal
from types import SimpleNamespace

import pytest
from solders.hash import Hash
from solders.keypair import Keypair

from bank.solana_devnet import (SolanaAdapter, anchor_text, create_keypair, is_address, load_keypair,
                                parse_amount)


def _adapter(client=None):
    ad = SolanaAdapter(keypair_path="unused", rpc_url="https://api.devnet.solana.com", client=client)
    ad._kp = Keypair()
    return ad


def test_addresses_are_validated_not_just_pattern_matched():
    assert is_address(str(Keypair().pubkey()))
    for bad in ["", "hello", "GE97ZT1100000000000001", "0OIl" * 10, "1" * 50]:
        assert not is_address(bad), bad


def test_amounts_and_hard_cap():
    assert parse_amount("0.01", Decimal(1)) == 10_000_000
    for bad in ["0", "-1", "abc", "nan", "2", "0.0000000001"]:
        with pytest.raises(ValueError):
            parse_amount(bad, Decimal(1))


def test_mainnet_is_refused():
    with pytest.raises(ValueError):
        SolanaAdapter(rpc_url="https://api.mainnet-beta.solana.com")


def test_transfer_is_signed_and_cannot_pay_itself():
    ad = _adapter()
    ix, lamports = ad.transfer_instructions(str(Keypair().pubkey()), "0.01", memo="INV-1")
    assert lamports == 10_000_000 and len(ix) == 2
    assert all(ad.build(ix, Hash.default()).verify_with_results())
    with pytest.raises(ValueError):
        ad.transfer_instructions(ad.address, "0.01")


def test_anchor_memo_is_short_and_has_no_document_text():
    rec = {"verdict": "BLOCK", "codes": ["PAYEE_IBAN_MISMATCH"], "decision_id": "d_1",
           "document": "secret invoice text " * 50}
    text = anchor_text(rec)
    assert text.startswith("fw:v1:BLOCK:PAYEE_IBAN_MISMATCH:d_1:") and "secret" not in text
    assert len(text.encode()) < 200


def test_pay_sends_one_signed_transaction():
    sent = []

    class FakeClient:
        async def get_latest_blockhash(self):
            return SimpleNamespace(value=SimpleNamespace(blockhash=Hash.default()))

        async def send_transaction(self, tx):
            sent.append(tx)
            return SimpleNamespace(value=tx.signatures[0])

        async def confirm_transaction(self, sig):
            return None

    ad = _adapter(FakeClient())
    out = asyncio.run(ad.pay(str(Keypair().pubkey()), "0.01"))
    assert len(sent) == 1 and out["signature"] == str(sent[0].signatures[0])
    assert "cluster=devnet" in out["explorer"]


def test_keypair_file_roundtrip_and_no_overwrite(tmp_path):
    p = tmp_path / "w.json"
    kp = create_keypair(p)
    assert load_keypair(p).pubkey() == kp.pubkey()
    with pytest.raises(FileExistsError):
        create_keypair(p)
