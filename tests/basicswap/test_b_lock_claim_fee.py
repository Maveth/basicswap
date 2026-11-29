"""UTXO adaptor swap payouts when the receiving node raises its relay floor."""

import unittest
from types import SimpleNamespace
from unittest.mock import Mock

from basicswap.basicswap import BasicSwap
from basicswap.chainparams import Coins
from basicswap.basicswap_util import TxTypes
from basicswap.contrib.test_framework.messages import (
    COutPoint,
    CTransaction,
    CTxIn,
    CTxOut,
)
from basicswap.interface.btc.btc import BTCInterface
from basicswap.interface.xbt.claim import adjust_rejected_claim, send_claim
from basicswap.rpc import RPCError
from basicswap.util import TemporaryError


class TestBLockClaimFee(unittest.TestCase):
    def setUp(self):
        self.client = Mock(spec=BasicSwap)
        self.bid = SimpleNamespace(bid_id=b"b" * 28, txns={})
        self.kind = TxTypes.XMR_SWAP_B_LOCK_SPEND
        self.ci = object.__new__(BTCInterface)
        self.settings = {}
        self.client.coin_clients = {self.ci.coin_type(): self.settings}
        tx = CTransaction()
        tx.vin = [CTxIn(COutPoint(123, 1))]
        tx.vout = [CTxOut(99891, b"\x00\x14" + b"k" * 20)]
        self.raw = tx.serialize()
        self.ci.createBLockSpendTx = Mock(return_value=(self.raw, 110))
        self.ci.publishTx = Mock()
        self.ci.findConfirmedTxnByHash = Mock(return_value=None)
        self.ci.signTxWithKey = Mock(side_effect=lambda raw, *a, **kw: raw)
        self.rejection = RPCError(
            {"code": -26, "message": "min relay fee not met, 110 < 550"}
        )

    def send(self):
        return send_claim(
            self.client,
            self.ci,
            self.bid,
            self.kind,
            None,
            b"lock",
            "dest",
            b"view",
            b"key",
            100001,
            1000,
            1,
        )

    def test_other_btc_pairs_use_existing_spend_path(self):
        self.client.xmr_based_coins = ()
        self.ci.spendBLockTx = Mock(return_value=b"txid")
        result = BasicSwap.sendBLockSpendTx(
            self.client, self.ci, self.bid, self.kind, None, b"lock", coin_a=Coins.LTC
        )
        self.assertEqual(result, (b"txid", True))
        self.ci.spendBLockTx.assert_called_once_with(b"lock")
        self.ci.createBLockSpendTx.assert_not_called()

    def test_retry_same_bytes_after_timeout_and_fee_rejection(self):
        self.settings["max_b_lock_claim_fee_sats"] = 550
        txid = self.ci.getTxid(self.raw)

        def publish(raw):
            self.client.commitDB.assert_called_once()
            self.assertEqual(self.bid.txns[self.kind].tx_data, raw)
            raise TimeoutError("timed out")

        self.ci.publishTx.side_effect = publish
        with self.assertRaises(TimeoutError):
            self.send()
        self.ci.publishTx.side_effect = self.rejection
        with self.assertRaisesRegex(TemporaryError, "110 < 550"):
            self.send()
        self.ci.publishTx.side_effect = None
        self.ci.publishTx.return_value = txid.hex()
        self.assertEqual(self.send(), (txid, True))
        self.assertEqual(
            [c.args[0] for c in self.ci.publishTx.call_args_list], [self.raw] * 3
        )
        self.ci.createBLockSpendTx.assert_called_once()
        self.ci.signTxWithKey.assert_not_called()

    def test_bounded_fee_preserves_outpoint_and_destination(self):
        self.settings["max_b_lock_claim_fee_sats"] = 550
        self.ci.publishTx.side_effect = self.rejection
        with self.assertRaisesRegex(TemporaryError, "550 sats"):
            self.send()
        spend = self.bid.txns[self.kind]
        new = self.ci.loadTx(spend.tx_data)
        old = self.ci.loadTx(self.raw)
        self.assertEqual(new.vin[0].serialize(), old.vin[0].serialize())
        self.assertEqual(new.vout[0].scriptPubKey, old.vout[0].scriptPubKey)
        self.assertEqual(new.vout[0].nValue, 100001 - 550)
        self.assertEqual(spend.tx_fee, 550)
        self.assertEqual(spend.txid, self.ci.getTxid(spend.tx_data))
        self.ci.signTxWithKey.assert_called_once_with(
            new.serialize_without_witness(), b"key", prev_amount=100001
        )
        self.assertEqual(self.client.commitDB.call_count, 2)
        self.ci.findConfirmedTxnByHash.return_value = {"height": 123}
        self.assertEqual(self.send(), (spend.txid, False))
        self.ci.publishTx.assert_called_once()

    def test_other_rejections_and_fee_limits(self):
        for cap, message in [
            (549, "mempool min fee not met, 110 < 550"),
            (100000, "min relay fee not met, 110 < 99999"),
            (550, "min relay fee not met"),
            (550, "min relay fee not met, 109 < 550"),
        ]:
            with self.subTest(cap=cap, message=message):
                self.settings["max_b_lock_claim_fee_sats"] = cap
                self.assertIsNone(
                    adjust_rejected_claim(
                        self.ci, self.raw, 110, b"key", ValueError(message), cap
                    )
                )
        self.ci.signTxWithKey.assert_not_called()
        self.ci.publishTx.side_effect = RPCError(
            {"code": -26, "message": "mandatory-script-verify-flag-failed"}
        )
        with self.assertRaises(RPCError):
            self.send()
