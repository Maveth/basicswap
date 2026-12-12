#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

import json
import socket
import threading
import unittest
import urllib.request

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from basicswap.light.backends import lookup_tx
from basicswap.light.channel import Channel, canonical
from basicswap.light.config import LightConfigError, load_config
from basicswap.light.relay import RelayError, check_event, event_message
from basicswap.light.server import LightState, check_request, serve


def _event(**over):
    base = {
        "kind": 4859,
        "pubkey": "ab" * 32,
        "id": "cd" * 32,
        "sig": "ef" * 64,
        "content": "sealed",
        "created_at": 1,
        "tags": [["t", "bsx"]],
    }
    base.update(over)
    return base


class Response:
    def __init__(self, data):
        self._data = data

    def read(self):
        return self._data

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class ConfigTests(unittest.TestCase):
    def test_local_and_public(self):
        cfg = load_config(
            {
                "listen": "127.0.0.1:12720",
                "nostr_relays": ["wss://relay.example/"],
                "coins": {
                    "xbt": {"backend": "local", "rpc_url": "http://127.0.0.1:9332"},
                    "btc": {"backend": "public", "electrum": ["electrum.example:50002"]},
                },
            }
        )
        self.assertEqual(cfg["coins"]["xbt"]["backend"], "rpc")
        self.assertEqual(cfg["coins"]["btc"]["backend"], "electrum")
        self.assertTrue(cfg["coins"]["btc"]["electrum"][0]["ssl"])

    def test_private_electrum_is_plaintext(self):
        cfg = load_config(
            {
                "coins": {
                    "xbt": {
                        "backend": "electrum",
                        "electrum": ["tcp://192.168.0.143:50001", "ssl://electrum.lazarus-xbt.xyz:50002"],
                    }
                }
            }
        )
        servers = cfg["coins"]["xbt"]["electrum"]
        self.assertFalse(servers[0]["ssl"])
        self.assertEqual(servers[0]["port"], 50001)
        self.assertTrue(servers[1]["ssl"])

    def test_wallet_and_amm_are_refused(self):
        for name in ("wallet", "amm", "seed"):
            with self.assertRaises(LightConfigError):
                load_config({"coins": {"btc": {name: "no", "backend": "local", "rpc_url": "http://x"}}})


class RelayTests(unittest.TestCase):
    def test_shape(self):
        self.assertIn('"EVENT"', event_message(_event()))
        with self.assertRaises(RelayError):
            check_event(_event(kind=1))
        with self.assertRaises(RelayError):
            check_event(_event(sig="aa"))


class ChannelTests(unittest.TestCase):
    def test_round_trip_and_approval(self):
        server = Channel()
        client = Channel()
        approval = Ed25519PrivateKey.generate()
        public = approval.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        server.pair(client.public, public)
        client.pair(server.public, public)
        self.assertEqual(client.open(server.seal({"op": "next"})), {"op": "next"})
        request = {"id": "1", "coin": "xbt", "purpose": "lock", "amount": "1", "address": "bc1q", "locktime": 1}
        signature = approval.sign(canonical(request))
        self.assertTrue(server.approval_valid(request, signature))
        self.assertFalse(server.approval_valid({**request, "amount": "2"}, signature))


class ServerTests(unittest.TestCase):
    def setUp(self):
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        self.config = load_config(
            {
                "listen": f"127.0.0.1:{port}",
                "coins": {"xbt": {"backend": "local", "rpc_url": "http://node.invalid/"}},
            }
        )
        self.sent = []
        self.state = LightState(self.config, sender=self.sent.append)

        class Opener:
            def open(self, req, timeout=None):
                body = json.loads(req.data.decode())
                self.method = body["method"]
                payload = {"result": {"hex": "abcd", "confirmations": 4}, "error": None}
                return Response(json.dumps(payload).encode())

        self.state.opener = Opener()
        self.httpd = serve(self.state)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.httpd.server_address[1]}"

    def tearDown(self):
        self.httpd.shutdown()
        self.thread.join(timeout=3)
        self.httpd.server_close()

    def _post(self, path, body, raw=False):
        data = body if raw else json.dumps(body).encode()
        req = urllib.request.Request(self.base + path, data=data)
        if raw:
            req.add_header("Content-Type", "application/octet-stream")
        try:
            with urllib.request.urlopen(req, timeout=5) as res:
                return res.status, res.read()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read()

    def test_info_has_no_wallet_and_no_amm(self):
        with urllib.request.urlopen(self.base + "/v1/info", timeout=5) as res:
            info = json.loads(res.read())
        self.assertFalse(info["wallets"])
        self.assertFalse(info["amm"])
        self.assertEqual(info["coins"], {"xbt": "rpc"})

    def test_pair_ask_and_approve(self):
        client = Channel()
        approval = Ed25519PrivateKey.generate()
        public = approval.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        status, _ = self._post("/v1/pair", {"code": "nope", "channel_public": "aa", "approval_public": "bb"})
        self.assertEqual(status, 403)
        status, body = self._post(
            "/v1/pair",
            {
                "code": self.state.pair_code,
                "channel_public": client.public.hex(),
                "approval_public": public.hex(),
            },
        )
        self.assertEqual(status, 200)
        peer = json.loads(body)["channel_public"]
        client.pair(bytes.fromhex(peer), public)
        self.assertFalse(self.state.info()["wallets"])

        status, body = self._post(
            "/v1/ask",
            {
                "coin": "xbt",
                "purpose": "claim",
                "amount": "1000",
                "address": "bc1qrefund",
                "locktime": 10,
            },
        )
        self.assertEqual(status, 400)

        status, body = self._post(
            "/v1/ask",
            {
                "coin": "xbt",
                "purpose": "lock",
                "amount": "1000",
                "address": "bc1qlock",
                "locktime": 800000,
            },
        )
        self.assertEqual(status, 200)
        waiting = json.loads(body)["id"]

        status, sealed = self._post("/v1/box", client.seal({"op": "next"}), raw=True)
        self.assertEqual(status, 200)
        shown = client.open(sealed)["request"]
        self.assertEqual(shown["id"], waiting)
        signature = approval.sign(canonical(shown))
        status, sealed = self._post(
            "/v1/box",
            client.seal({"op": "decision", "id": waiting, "signature": signature.hex()}),
            raw=True,
        )
        self.assertEqual(status, 200)
        self.assertTrue(client.open(sealed)["ok"])
        self.assertIn(waiting, self.state.approved)

        found = lookup_tx(self.config["coins"]["xbt"], "ab" * 32, opener=self.state.opener)
        self.assertEqual(found["confirmations"], 4)


class RequestTests(unittest.TestCase):
    def test_claim_requires_the_other_lock(self):
        with self.assertRaises(LightConfigError):
            check_request(
                {
                    "coin": "xbt",
                    "purpose": "claim",
                    "amount": "1",
                    "address": "bc1q",
                    "locktime": 1,
                }
            )


if __name__ == "__main__":
    unittest.main()
