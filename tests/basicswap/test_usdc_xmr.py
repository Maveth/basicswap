#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import json
import os
import subprocess
import unittest

from basicswap.light.backends import address_balance
from basicswap.light.config import load_config, load_config_file
from basicswap.light.connor import usdc_bid, usdc_contract, usdc_sign_proof


class _Body:
    def __init__(self, raw):
        self.raw = raw

    def read(self):
        return self.raw

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False


class EvmBalanceTests(unittest.TestCase):
    def test_one_coin_is_one_display_unit(self):
        # 10**18 wei is one Arc coin. The display unit is wei / 10**18.
        payload = json.dumps({"jsonrpc": "2.0", "id": "light", "result": hex(10**18)}).encode()

        def opener(_req, timeout=None):
            return _Body(payload)

        parts = address_balance(
            {"backend": "evm", "rpc": ["https://rpc.example"], "wei_per_unit": 10**10},
            "usdc",
            "0x" + "ab" * 20,
            opener=opener,
        )
        self.assertEqual(parts["spendable"], 1.0)
        self.assertEqual(parts["pending"], 0.0)

    def test_live_config_accepts_usdc(self):
        path = "/mnt/Apps/bitcoin/light-relay.json"
        if not os.path.isfile(path):
            self.skipTest("live config is not on this machine")
        cfg = load_config_file(path)
        self.assertEqual(cfg["coins"]["usdc"]["backend"], "evm")
        self.assertTrue(cfg["coins"]["usdc"]["rpc"])

    def test_config_rejects_a_plain_http_evm_url(self):
        with self.assertRaises(Exception):
            load_config(
                {
                    "listen": "127.0.0.1:9",
                    "coins": {"usdc": {"backend": "evm", "rpc": ["http://rpc.example"]}},
                }
            )


class UsdcBidTests(unittest.TestCase):
    def test_his_bid_message_round_trips(self):
        address, chain = usdc_contract()
        self.assertEqual(address, "0x7df19AD2321ad2dA0F20e9c1d51378D9eb100eA6")
        self.assertEqual(chain, 5042)
        offer = bytes.fromhex("ab" * 28)
        proof = usdc_sign_proof(bytes.fromhex("11" * 32), offer)
        bid = usdc_bid(
            offer,
            100000000,
            25000,
            3600,
            "0x19E7E376E7C213B7E7e7e46cc70A5dD086DAff2A",
            bytes.fromhex("22" * 32),
            proof,
        )
        self.assertEqual(bid["type"], 17)
        self.assertEqual(bid["payload"][0], 17)
        self.assertEqual(bid["amount"], 100000000)
        self.assertEqual(bid["amount_to"], 25000)
        self.assertEqual(bid["claimer"], "0x19E7E376E7C213B7E7e7e46cc70A5dD086DAff2A")
        self.assertEqual(bid["contract"], address)
        self.assertEqual(len(bid["pubkey"]), 33)


class AddressTests(unittest.TestCase):
    def test_extension_matches_the_bip32_account(self):
        node = os.environ.get(
            "NODE",
            "/mnt/Apps/ops/docker-pool/data/overlay2/d2c352bc9139be7e0a1ada5adcd7456fc5edcf25b9615169ff4a249aca093606/diff/usr/bin/node",
        )
        if not os.path.isfile(node):
            self.skipTest("node is not on this machine")
        script = r"""
import { deriveAddress } from "./wallet.js";
const mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const usdc = await deriveAddress(mnemonic, "usdc", 0);
const xmr = await deriveAddress(mnemonic, "xmr", 0);
const sub = await deriveAddress(mnemonic, "xmr", 1);
process.stdout.write(JSON.stringify({ usdc: usdc.address, xmr: xmr.address, sub: sub.address }));
"""
        out = subprocess.check_output(
            [node, "--input-type=module", "-e", script],
            cwd="/mnt/Apps/src/basicswap-light/extension",
            text=True,
        )
        got = json.loads(out)
        self.assertTrue(got["usdc"].startswith("0x"))
        self.assertEqual(len(got["usdc"]), 42)
        self.assertTrue(got["xmr"].startswith("4"))
        self.assertEqual(len(got["xmr"]), 95)
        self.assertTrue(got["sub"].startswith("8"))
        self.assertNotEqual(got["sub"], got["xmr"])
        import hashlib
        import hmac
        import sys

        sys.path.insert(0, "/mnt/Apps/src/pydeps")
        from coincurve import PublicKey
        from Crypto.Hash import keccak

        seed = hashlib.pbkdf2_hmac("sha512", "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about".encode(), b"mnemonic", 2048)
        I = hmac.new(b"Bitcoin seed", seed, hashlib.sha512).digest()
        k, c = I[:32], I[32:]
        n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

        def child(secret, chain, index):
            data = b"\x00" + secret + index.to_bytes(4, "big")
            nxt = hmac.new(chain, data, hashlib.sha512).digest()
            ki = (int.from_bytes(nxt[:32], "big") + int.from_bytes(secret, "big")) % n
            return ki.to_bytes(32, "big"), nxt[32:]

        for index in (44 + 0x80000000, 44 + 0x80000000, 0x80000000, 44445555 + 0x80000000, 1 + 0x80000000, 21 + 0x80000000, 0x80000000):
            k, c = child(k, c, index)
        xy = PublicKey.from_secret(k).format(compressed=False)[1:]
        digest = keccak.new(digest_bits=256, data=xy).digest()
        raw = digest[12:].hex()
        hashed = keccak.new(digest_bits=256, data=raw.encode()).hexdigest()
        want = "0x" + "".join(ch.upper() if ch.isalpha() and int(hashed[i], 16) >= 8 else ch for i, ch in enumerate(raw))
        self.assertEqual(got["usdc"], want)


if __name__ == "__main__":
    unittest.main()
