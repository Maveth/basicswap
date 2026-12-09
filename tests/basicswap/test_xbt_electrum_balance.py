import unittest
from unittest.mock import Mock

from basicswap.basicswap import BasicSwap
from basicswap.basicswap_util import SwapTypes
from basicswap.chainparams import Coins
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

    def test_pending_balance_is_not_exposed_to_amm_or_stored(self):
        self.client.ci.return_value = self.ci
        self.ci._wallet_manager.getCachedTotalBalance.return_value = 25_511_620
        pending = BasicSwap.getWalletInfo(self.client, Coins.BTCB2)
        self.assertTrue(pending["balance_pending"])
        self.assertNotIn("balance", pending)
        self.client.getWalletInfo.return_value = pending
        self.client.getBlockchainInfo.return_value = {}
        self.client.coin_clients = {Coins.BTCB2: {}}
        self.client._updating_wallets_info = {}
        BasicSwap.updateWalletInfo(self.client, Coins.BTCB2)
        self.client.addWalletInfoRecord.assert_not_called()

    def test_first_scan_checks_all_addresses_and_accepts_real_zero(self):
        wm = self.ci._wallet_manager
        wm.getAllAddresses.return_value = []
        with self.assertRaises(TemporaryError):
            self.ci._queryElectrumWalletInfo(funded_only=True)
        self.assertIsNone(getattr(self.ci, "_cached_wallet_info", None))
        wm.getAllAddresses.return_value = ["deposit"]
        wm.getPendingTxs.return_value = []
        self.ci._backend.getDetailedBalance.return_value = {
            "deposit": {"confirmed": 0, "unconfirmed": 0}
        }
        self.ci._queryElectrumWalletInfo(funded_only=True)
        self.assertFalse(wm.getAllAddresses.call_args.kwargs["funded_only"])
        self.assertEqual(self.ci.getWalletInfo()["balance"], 0)
        self.assertNotIn("syncing", self.ci.getWalletInfo())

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
