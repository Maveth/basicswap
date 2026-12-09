import unittest
from unittest.mock import Mock

from basicswap.basicswap import BasicSwap
from basicswap.basicswap_util import SwapTypes
from basicswap.interface.btcb2.btcb2 import BTCB2Interface
from basicswap.util import BalanceError, TemporaryError


class TestXbtElectrumBidBalance(unittest.TestCase):
    def setUp(self):
        self.ci = BTCB2Interface.__new__(BTCB2Interface)
        self.ci._connection_type = "electrum"
        self.ci._backend = Mock()
        wm = self.ci._wallet_manager = Mock()
        wm.getSignableAddresses.return_value = {
            "deposit": "external",
            "change": "internal",
        }
        wm.getInternalAddresses.return_value = ["change"]
        wm.isUTXOLocked.return_value = False
        self.output = {
            "txid": "ab" * 32,
            "vout": 0,
            "value": 25_511_620,
            "confirmations": 18,
        }
        self.ci._backend.getBatchUnspent.return_value = {"external": [self.output]}
        self.client = Mock(
            xmr_based_coins=set(),
            scriptless_coins=set(),
            evm_contract_coins=set(),
            debug_logs=True,
        )

    def bid_check(self, sats):
        BasicSwap.ensureWalletCanSend(
            self.client, self.ci, SwapTypes.EVM_XMR_SWAP, sats, 346, for_offer=False
        )

    def test_bid_before_first_balance_refresh(self):
        self.bid_check(14_614_125)
        self.assertEqual(self.ci.getSpendableBalance(), 25_511_620)
        self.bid_check(25_511_274)
        with self.assertRaises(BalanceError):
            self.bid_check(25_511_275)

    def test_reserved_and_unconfirmed_outputs(self):
        self.ci._cached_wallet_info = {"balance": 1}
        self.ci._wallet_manager.isUTXOLocked.return_value = True
        self.assertEqual(self.ci.getSpendableBalance(), 0)
        with self.assertRaises(BalanceError):
            self.bid_check(14_614_125)
        self.ci._wallet_manager.isUTXOLocked.return_value = False
        self.output["confirmations"] = 0
        self.assertEqual(self.ci.getSpendableBalance(), 0)
        self.ci._backend.getBatchUnspent.return_value = {"internal": [self.output]}
        self.assertEqual(self.ci.getSpendableBalance(), 25_511_620)

    def test_unavailable_electrum(self):
        self.ci._backend.getBatchUnspent.side_effect = ConnectionError("offline")
        with self.assertRaises(TemporaryError):
            self.bid_check(14_614_125)

    def test_node_rpc(self):
        self.ci._connection_type = "rpc"
        self.ci.rpc_wallet = Mock(return_value={"mine": {"trusted": "0.25511620"}})
        self.assertEqual(self.ci.getSpendableBalance(), 25_511_620)
        self.ci.rpc_wallet.assert_called_once_with("getbalances")
