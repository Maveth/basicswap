"""Verify an inherited UTXO spend against two independent regtest daemons."""

import json
import os
import socket
import subprocess
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import Mock

from basicswap.interface.xbt.xbt import XBTInterface


def start_node(stack, bindir, datadir, extra_args, network="-regtest"):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        rpc_port = sock.getsockname()[1]
    args = [f"-datadir={datadir}", f"-rpcport={rpc_port}"]
    if network:
        args.append(network)
    datadir.mkdir()
    process = subprocess.Popen(
        [
            str(bindir / "bitcoind"),
            *args,
            "-listen=0",
            "-dnsseed=0",
            "-connect=0",
            "-printtoconsole=0",
            *extra_args,
        ]
    )

    def cleanup():
        process.terminate()
        process.wait(timeout=30)

    stack.callback(cleanup)

    def rpc(method, *params):
        output = subprocess.check_output(
            [
                str(bindir / "bitcoin-cli"),
                *args,
                "-rpcwait",
                "-rpcwaittimeout=20",
                method,
                *params,
            ],
            text=True,
            timeout=90,
        ).strip()
        return output

    return rpc


class TestForkReplay(unittest.TestCase):
    def test_bootstrap_without_spending(self):
        bindir = Path(os.environ["TEST_PATH"]) / "bin" / "bitcoinblake2b"
        for network, arg in (("mainnet", None), ("testnet", "-testnet4")):
            with (
                self.subTest(network=network),
                tempfile.TemporaryDirectory() as tmp,
                ExitStack() as stack,
            ):
                node = start_node(stack, bindir, Path(tmp) / "node", [], network=arg)
                ci = object.__new__(XBTInterface)
                ci._connection_type = "rpc"
                ci._network = network

                def rpc(method, params=None):
                    raw = node(method, *[str(p) for p in (params or [])])
                    return json.loads(raw) if method == "getdeploymentinfo" else raw

                ci.rpc = rpc
                ci.checkSwapChain(allow_sync=True)
                with self.assertRaisesRegex(ValueError, "fork is not active"):
                    ci.checkSwapChain()

    def test_wallet_withdrawal(self):
        bindir = Path(os.environ["TEST_PATH"]) / "bin" / "bitcoinblake2b"
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
            node = start_node(
                stack,
                bindir,
                Path(tmp) / "node",
                ["-testactivationheight=blake2b@1", "-fallbackfee=0.00002"],
            )
            node("createwallet", "bsx")
            addr = node("getnewaddress", "", "bech32")
            node("generatetoaddress", "110", addr)
            ci = object.__new__(XBTInterface)
            ci._network = "regtest"
            ci._connection_type = "rpc"
            ci._conf_target = 2

            def rpc(method, params=None):
                args = [
                    p if isinstance(p, str) else json.dumps(p) for p in params or []
                ]
                raw = node(method, *args)
                if method in (
                    "getdeploymentinfo",
                    "fundrawtransaction",
                    "signrawtransactionwithwallet",
                ):
                    return json.loads(raw)
                return raw

            ci.rpc = ci.rpc_wallet = rpc
            # More than a single coinbase output requires full UTXO context.
            txid = ci.withdrawCoin(55, node("getnewaddress", "", "bech32"), False)
            tx = json.loads(node("getrawtransaction", txid, "true"))
            self.assertGreater(len(tx["vin"]), 1)
            for vin in tx["vin"]:
                self.assertTrue(vin["txinwitness"][0].endswith("21"))

    def test_electrum_multi_input_signatures(self):
        bindir = Path(os.environ["TEST_PATH"]) / "bin" / "bitcoinblake2b"
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
            node = start_node(
                stack, bindir, Path(tmp) / "node", ["-testactivationheight=blake2b@1"]
            )
            ci = object.__new__(XBTInterface)
            ci._network = "regtest"
            keys = [ci.getNewRandomKey() for _ in range(2)]
            addresses = [ci.pubkey_to_segwit_address(ci.getPubkey(k)) for k in keys]
            inputs, utxos = [], []
            for address in addresses:
                bh = json.loads(node("generatetoaddress", "1", address))[0]
                cb = json.loads(node("getblock", bh, "2"))["tx"][0]
                output = next(
                    o for o in cb["vout"] if o["scriptPubKey"].get("address") == address
                )
                outpoint = {"txid": cb["txid"], "vout": output["n"]}
                inputs.append(outpoint)
                utxos.append(
                    dict(
                        outpoint,
                        address=address,
                        value=ci.make_int(str(output["value"])),
                    )
                )
            node("generatetoaddress", "101", addresses[0])
            raw = node(
                "createrawtransaction",
                json.dumps(inputs),
                json.dumps({addresses[1]: 99.9999}),
            )
            ci._connection_type = "electrum"
            ci.checkSwapChain = Mock()
            ci.getBackend = Mock()
            ci._getPendingUtxos = Mock(return_value=utxos)
            ci._clearPendingUtxos = Mock()
            ci._log = Mock()
            wm = Mock()
            ci.getWalletManager = Mock(return_value=wm)
            wm.getPrivateKey.side_effect = lambda _, addr: keys[addresses.index(addr)]
            signed = ci.signTxWithWallet(bytes.fromhex(raw))
            ci.checkSwapChain.assert_called_once()
            tx = ci.loadTx(signed)
            for witness in tx.wit.vtxinwit:
                self.assertEqual(witness.scriptWitness.stack[0][-1], 0x21)
            result = json.loads(node("testmempoolaccept", json.dumps([signed.hex()])))
            self.assertTrue(result[0]["allowed"], result)

    def test_common_output(self):
        bindir = Path(os.environ["TEST_PATH"]) / "bin"
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
            btc = start_node(stack, bindir / "bitcoin", Path(tmp) / "btc", [])
            xbt = start_node(
                stack,
                bindir / "bitcoinblake2b",
                Path(tmp) / "xbt",
                ["-testactivationheight=blake2b@2"],
            )
            ci = object.__new__(XBTInterface)
            private_key = ci.getNewRandomKey()
            public_key = ci.getPubkey(private_key)
            script = bytes([33]) + public_key + bytes([0xAC])
            descriptor = json.loads(
                btc("getdescriptorinfo", f"wsh(pk({public_key.hex()}))")
            )["descriptor"]
            address = json.loads(btc("deriveaddresses", descriptor))[0]
            shared_hash = json.loads(btc("generatetoaddress", "1", address))[0]
            self.assertEqual(xbt("submitblock", btc("getblock", shared_hash, "0")), "")
            shared_tx = json.loads(btc("getblock", shared_hash, "2"))["tx"][0]
            for node in [btc, xbt]:
                node("generatetoaddress", "101", address)
            self.assertNotEqual(btc("getblockhash", "2"), xbt("getblockhash", "2"))
            inputs = json.dumps([{"txid": shared_tx["txid"], "vout": 0}])
            amount = shared_tx["vout"][0]["value"]
            tx = bytes.fromhex(
                xbt(
                    "createrawtransaction",
                    inputs,
                    json.dumps({address: amount - 0.001}),
                )
            )
            sig = ci.signTx(private_key, tx, 0, script, round(amount * 100000000))
            raw = json.dumps([ci.setTxSignature(tx, [sig, script]).hex()])
            self.assertTrue(json.loads(xbt("testmempoolaccept", raw))[0]["allowed"])
            self.assertFalse(json.loads(btc("testmempoolaccept", raw))[0]["allowed"])
