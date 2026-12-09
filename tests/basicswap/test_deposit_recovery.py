import unittest
from unittest.mock import Mock

from basicswap.chainparams import Coins
from basicswap.contrib.test_framework.messages import (
    CTransaction,
    COutPoint,
    CTxIn,
    CTxOut,
)
from basicswap.interface.btc.btc import BTCInterface
from basicswap.interface.btcb2.btcb2 import BTCB2Interface
from basicswap.interface.btcb2.recovery import (
    recover_deposit,
    check_btc_replay,
    find_deposits,
)
from basicswap.util.extkey import ExtKeyPair
from tests.basicswap.util.common import PORT_OFS, REQUIRED_SETTINGS
from tests.basicswap import test_xbt_scripts


class TestRecovery(unittest.TestCase):
    start_node = test_xbt_scripts.Test.start_node

    def test_two_chain_wallet_recovery(self):
        btc = self.start_node("bitcoin", 31333 + PORT_OFS)
        xbt = self.start_node(
            "bitcoinblake2b", 31332 + PORT_OFS, "-testactivationheight=blake2b@2"
        )
        settings = dict(REQUIRED_SETTINGS, rpcport=0, rpcauth="none")
        a, b = BTCInterface(settings, "regtest"), BTCB2Interface(settings, "regtest")
        coins = {Coins.BTC: a, Coins.BTCB2: b}
        swap = Mock(chain="regtest")
        swap.ci.side_effect = coins.__getitem__
        swap.checkWalletSeed.return_value = True
        swap.getWalletManager().isUTXOLocked.return_value = False
        swap.getFeeRateForCoin.return_value = (0.00002, "test")
        deposits, seeds = {}, {}
        for ci, rpc in ((a, btc), (b, xbt)):
            coin = ci.coin_type()
            seed = ci.getNewRandomKey()
            root = ExtKeyPair()
            root.set_seed(seed)
            path = "84h/0h/0h/0/2"
            key = root.derive_path(path)._key
            addr = ci.pubkey_to_segwit_address(ci.getPubkey(key))
            deposits[coin], seeds[coin] = addr, seed
            ci.rpc = rpc

            def local_rpc(method, args=None, *, own=addr):
                if method == "listlockunspent":
                    return []
                if method == "getwalletinfo":
                    return {}
                if method == "getaddressinfo":
                    return dict(
                        ismine=args[0] == own, address=args[0], hdkeypath="m/" + path
                    )
                raise AssertionError(method)

            ci.rpc_wallet = local_rpc
        swap.getWalletKey.side_effect = lambda c, i: seeds[c]
        swap.getCachedAddressForCoin.side_effect = deposits.__getitem__

        # Pay both test wallets from one common parent and confirm it independently on each chain.
        mining_key = a.getNewRandomKey()
        address = a.pubkey_to_segwit_address(a.getPubkey(mining_key))
        first = btc("generatetoaddress", [1, address])[0]
        xbt("submitblock", [btc("getblock", [first, 0])])
        parent = btc("getblock", [first, 2])["tx"][0]
        for rpc in (btc, xbt):
            rpc("generatetoaddress", [101, address], timeout=120)
        tx = CTransaction()
        tx.vin = [CTxIn(COutPoint(int(parent["txid"], 16), 0), nSequence=0xFFFFFFFD)]
        total = a.make_int(parent["vout"][0]["value"])
        tx.vout = [
            CTxOut(total // 2 - 1000, a.getDestForAddress(deposits[c]))
            for c in (Coins.BTCB2, Coins.BTC)
        ]
        funding = a._signTxWithKeyLocal(tx.serialize(), mining_key, total).hex()
        for rpc in (btc, xbt):
            txid = rpc("sendrawtransaction", [funding])
            rpc("generatetoaddress", [1, address])
        output = txid + ":0"
        with self.assertRaisesRegex(Exception, "Split the matching"):
            recover_deposit(swap, Coins.BTC, output)

        # The XBT wallet already owns output 0. Its protected split needs a fresh self-address.
        replacement_path = "84h/0h/0h/0/3"
        root = ExtKeyPair()
        root.set_seed(seeds[Coins.BTCB2])
        replacement = b.pubkey_to_segwit_address(
            b.getPubkey(root.derive_path(replacement_path)._key)
        )
        old_rpc = b.rpc_wallet
        b.rpc_wallet = lambda m, p=None: (
            dict(ismine=True, address=replacement, hdkeypath="m/" + replacement_path)
            if m == "getaddressinfo" and p == [replacement]
            else old_rpc(m, p)
        )
        b.getNewAddress = Mock(return_value=replacement)
        preview = recover_deposit(swap, Coins.BTCB2, output)
        self.assertEqual(preview["destination"], replacement)
        with self.assertRaisesRegex(Exception, "Preview again"):
            recover_deposit(
                swap, Coins.BTCB2, output, confirm="wrong", destination=replacement
            )
        self.assertEqual(xbt("getrawmempool"), [])
        split = recover_deposit(
            swap, Coins.BTCB2, output, confirm=preview["id"], destination=replacement
        )
        raw = xbt("getrawtransaction", [split])
        self.assertFalse(btc("testmempoolaccept", [[raw]])[0]["allowed"])
        with self.assertRaisesRegex(Exception, "Split the matching"):
            recover_deposit(swap, Coins.BTC, output)
        xbt("generatetoaddress", [1, address])
        p = recover_deposit(swap, Coins.BTC, output)
        self.assertEqual(p["destination"], deposits[Coins.BTC])
        btc_id = recover_deposit(
            swap, Coins.BTC, output, confirm=p["id"], destination=p["destination"]
        )
        self.assertEqual(btc_id, p["id"])
        btc("generatetoaddress", [1, address])
        self.assertIsNotNone(btc("gettxout", [btc_id, 0]))
        self.assertIsNotNone(xbt("gettxout", [split, 0]))
        # A deposit on XBT using BTC keys also recovers without moving its BTC twin.
        other = txid + ":1"
        # Exercise the Electrum spending path against that same confirmed transaction.
        # The server double supplies regtest chain data in Electrum's wire formats.
        backend = Mock()
        b._backend = backend
        b._connection_type = "electrum"
        b.checkSwapChain = Mock()
        backend.getTransactionRaw.return_value = funding
        backend.getBatchUnspent.return_value = {
            b.addressToScripthash(deposits[Coins.BTC]): [
                {"txid": txid, "vout": 1, "height": 103, "value": tx.vout[1].nValue}
            ]
        }
        b._verifyTxMerkleElectrum = Mock(return_value=None)
        b._wallet_manager = Mock()
        native_root = ExtKeyPair()
        native_root.set_seed(seeds[Coins.BTCB2])
        b._wallet_manager.getPrivateKey.side_effect = lambda coin, addr: (
            native_root.derive_path(path)._key if addr == deposits[Coins.BTCB2] else None
        )
        backend.broadcastTransaction.side_effect = lambda raw: xbt(
            "sendrawtransaction", [raw]
        )
        self.assertEqual(find_deposits(swap, Coins.BTCB2, "")[0]["outpoint"], other)
        with self.assertRaisesRegex(ValueError, "verified block header"):
            recover_deposit(swap, Coins.BTCB2, other)
        b._verifyTxMerkleElectrum.return_value = True
        swap.getWalletManager().isUTXOLocked.return_value = True
        with self.assertRaisesRegex(ValueError, "reserved for a swap"):
            recover_deposit(swap, Coins.BTCB2, other)
        swap.getWalletManager().isUTXOLocked.return_value = False
        p = recover_deposit(swap, Coins.BTCB2, other)
        with self.assertRaisesRegex(ValueError, "distinct local"):
            recover_deposit(
                swap, Coins.BTCB2, other, confirm=p["id"], destination=address
            )
        swap.getFeeRateForCoin.return_value = (0.00003, "updated")
        with self.assertRaisesRegex(ValueError, "Preview again"):
            recover_deposit(
                swap, Coins.BTCB2, other, confirm=p["id"], destination=p["destination"]
            )
        backend.broadcastTransaction.assert_not_called()
        swap.getFeeRateForCoin.return_value = (0.00002, "test")
        recovered = recover_deposit(
            swap, Coins.BTCB2, other, confirm=p["id"], destination=p["destination"]
        )
        self.assertEqual(recovered, p["id"])
        self.assertIsNotNone(btc("gettxout", [txid, 1]))
        self.assertFalse(
            btc("testmempoolaccept", [[xbt("getrawtransaction", [recovered])]])[0][
                "allowed"
            ]
        )

    def test_electrum_mempool_and_failed_history(self):
        ci = Mock()
        server = ci.getBackend().getServer()
        for reply in (None, [{"height": 0}], [{"height": -1}]):
            server.call.return_value = reply
            with self.assertRaises(ValueError):
                check_btc_replay(ci, "addr", "ff" * 32, 0)
        server.call.side_effect = TimeoutError()
        with self.assertRaises(TimeoutError):
            check_btc_replay(ci, "addr", "ff" * 32, 0)

    def test_unknown_wallets_cannot_scan(self):
        with self.assertRaises(ValueError):
            find_deposits(Mock(), Coins.LTC, "")
