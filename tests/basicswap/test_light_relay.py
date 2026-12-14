#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

import json
import os
import socket
import tempfile
import threading
import unittest
import urllib.request

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from basicswap.light.backends import BackendError, lookup_tx, split_coinbase
from basicswap.light.chain import add_witness, assemble_signed_tx, txid_of
from basicswap.light.chain import witness_item
from basicswap.light.locktx import (
    build_lock,
    build_payment,
    build_shared_spend,
    check_claim_spend,
    check_leader_refund,
    check_refund_output,
    check_refund_script,
    check_refund_spend_tx,
    check_their_lock,
    fee_matches,
    p2wpkh,
    p2wsh,
    refund_script,
)
from basicswap.light.bidmsg import event_msgid, smsg_msgid
from basicswap.light.pubkey import add_pubkeys, pubkey_from_scalar, verify_adaptor, verify_key_proof, verify_sig
from basicswap.light.server import _claim_prompt, _from_maker, _swap_for_bid, refund_prompt
from basicswap.light.store import SwapStore
from basicswap.light.channel import Channel, canonical
from basicswap.light.config import LightConfigError, load_config
from basicswap.light.nostr_link import NostrLinkError, read_ok
from basicswap.light.relay import RelayError, check_event, event_message
from basicswap.light.server import LightState, Signer, check_request, serve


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
        self.assertIsNone(cfg["pairs"])

    def test_named_pairs_are_the_only_trades(self):
        from basicswap.light.coins import site_trades

        cfg = load_config(
            {
                "listen": "127.0.0.1:9",
                "coins": {
                    "xbt": {"backend": "electrum", "electrum": ["electrum.example:50002"]},
                    "btc": {"backend": "electrum", "electrum": ["electrum.example:50002"]},
                    "ltc": {"backend": "electrum", "electrum": ["electrum.example:50002"]},
                },
                "pairs": [["XBT", "BTC"]],
            }
        )
        self.assertEqual(cfg["pairs"], [["xbt", "btc"]])
        self.assertTrue(site_trades(cfg["pairs"], "btc", "xbt"))
        self.assertFalse(site_trades(cfg["pairs"], "ltc", "xbt"))
        self.assertTrue(site_trades(None, "ltc", "xbt"))
        self.assertEqual(LightState(cfg).info()["pairs"], [["xbt", "btc"]])
        with self.assertRaises(LightConfigError):
            load_config(
                {
                    "listen": "127.0.0.1:9",
                    "coins": {"xbt": {"backend": "electrum", "electrum": ["electrum.example:50002"]}},
                    "pairs": [["xbt", "ltc"]],
                }
            )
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
        restored = Channel.from_private(server.private_bytes())
        restored.pair(client.public, public)
        self.assertEqual(restored.public, server.public)
        self.assertEqual(restored.open(client.seal({"op": "next"})), {"op": "next"})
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

    def _post(self, path, body, raw=False, signer=None):
        data = body if raw else json.dumps(body).encode()
        req = urllib.request.Request(self.base + path, data=data)
        if raw:
            req.add_header("Content-Type", "application/octet-stream")
        if signer:
            req.add_header("X-Signer", signer)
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
        paired = json.loads(body)
        peer = paired["channel_public"]
        signer_id = paired["signer_id"]
        client.pair(bytes.fromhex(peer), public)
        self.assertFalse(self.state.info()["wallets"])
        self.signer_id = signer_id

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

        status, sealed = self._post("/v1/box", client.seal({"op": "next"}), raw=True, signer=self.signer_id)
        self.assertEqual(status, 200)
        shown = client.open(sealed)["request"]
        self.assertEqual(shown["id"], waiting)
        signature = approval.sign(canonical(shown))
        status, sealed = self._post(
            "/v1/box",
            client.seal({"op": "decision", "id": waiting, "signature": signature.hex()}),
            raw=True,
            signer=self.signer_id,
        )
        self.assertEqual(status, 200)
        self.assertTrue(client.open(sealed)["ok"])
        signer = self.state.signers[self.signer_id]
        self.assertIn(waiting, signer.approved)

        other = Channel()
        other_key = Ed25519PrivateKey.generate()
        other_pub = other_key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        status, body = self._post(
            "/v1/pair",
            {
                "code": self.state.pair_code,
                "channel_public": other.public.hex(),
                "approval_public": other_pub.hex(),
            },
        )
        self.assertEqual(status, 200)
        other_id = json.loads(body)["signer_id"]
        other.pair(bytes.fromhex(json.loads(body)["channel_public"]), other_pub)
        self.state.signers[other_id].approval = "manual"
        status, sealed = self._post(
            "/v1/box",
            other.seal({"op": "open_swap", "offer": {"id": "abc", "side": "buy", "amount": "0.1", "coin": "BTC"}}),
            raw=True,
            signer=other_id,
        )
        self.assertEqual(status, 200)
        opened = other.open(sealed)["swap"]
        self.assertEqual(opened["state"], "failed")
        self.assertIn("proof", opened["detail"])
        status, sealed = self._post("/v1/box", client.seal({"op": "status"}), raw=True, signer=self.signer_id)
        self.assertEqual(client.open(sealed)["swaps"], [])
        self.assertEqual(self.state.walk_once(), 0)
        tracked = self.state.signers[other_id].swaps[opened["id"]]
        tracked["state"] = "approved"
        tracked["bid_event"] = {"id": "cd" * 32}
        self.assertEqual(self.state.walk_once(), 1)
        self.assertEqual(tracked["state"], "watching")

        found = lookup_tx(self.config["coins"]["xbt"], "ab" * 32, opener=self.state.opener)
        self.assertEqual(found["confirmations"], 4)

    def test_ticket_pairs_twice_for_the_same_extension(self):
        status, body = self._post("/v1/ticket", {})
        self.assertEqual(status, 200)
        code = json.loads(body)["code"]
        client = Channel()
        approval = Ed25519PrivateKey.generate()
        public = approval.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        payload = {
            "code": code,
            "channel_public": client.public.hex(),
            "approval_public": public.hex(),
        }
        status, first = self._post("/v1/pair", payload)
        self.assertEqual(status, 200)
        status, second = self._post("/v1/pair", payload)
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(first)["signer_id"], json.loads(second)["signer_id"])
        other = Channel()
        status, refused = self._post(
            "/v1/pair",
            {
                "code": code,
                "channel_public": other.public.hex(),
                "approval_public": public.hex(),
            },
        )
        self.assertEqual(status, 403)
        self.assertIn("already used", json.loads(refused)["error"])
        status, missing = self._post("/v1/pair", {**payload, "code": "0" * 16})
        self.assertEqual(status, 403)
        self.assertIn("expired", json.loads(missing)["error"])

    def test_disconnect_drops_only_that_signer(self):
        def enroll():
            client = Channel()
            approval = Ed25519PrivateKey.generate()
            public = approval.public_key().public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw
            )
            status, body = self._post(
                "/v1/pair",
                {
                    "code": self.state.pair_code,
                    "channel_public": client.public.hex(),
                    "approval_public": public.hex(),
                },
            )
            self.assertEqual(status, 200)
            paired = json.loads(body)
            client.pair(bytes.fromhex(paired["channel_public"]), public)
            return client, paired["signer_id"]

        first, first_id = enroll()
        _second, second_id = enroll()
        status, sealed = self._post("/v1/box", first.seal({"op": "disconnect"}), raw=True, signer=first_id)
        self.assertEqual(status, 200)
        self.assertTrue(first.open(sealed)["ok"])
        self.assertNotIn(first_id, self.state.signers)
        self.assertIn(second_id, self.state.signers)
        status, _ = self._post("/v1/box", first.seal({"op": "status"}), raw=True, signer=first_id)
        self.assertEqual(status, 400)


class StoreTests(unittest.TestCase):
    def test_incomplete_swap_is_restored_for_the_same_signer(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "light-swaps.json")
            config = load_config(
                {
                    "listen": "127.0.0.1:9",
                    "coins": {"btc": {"backend": "electrum", "electrum": ["electrum.example:50002"]}},
                }
            )
            state = LightState(config, store_path=path)
            signer = Signer()
            signer.owner = "ab" * 32
            signer.swaps["swap-1"] = {
                "id": "swap-1",
                "state": "pending",
                "recovery": {
                    "address": "bc1qexample",
                    "note": "keep this until the swap ends",
                },
            }
            signer.pending["prompt-1"] = {
                "id": "prompt-1",
                "purpose": "refund",
                "coin": "btc",
                "amount": "0.1",
                "address": "bc1qexample",
                "locktime": 0,
            }
            with state._lock:
                state.persist(signer)
            self.assertTrue(state.durable(signer, "swap-1"))
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)

            restarted = LightState(config, store_path=path)
            fresh = Signer()
            with restarted._lock:
                restarted.restore(signer.owner, fresh)
            self.assertEqual(fresh.swaps["swap-1"]["recovery"]["address"], "bc1qexample")
            self.assertEqual(fresh.pending["prompt-1"]["purpose"], "refund")
            self.assertTrue(restarted.durable(fresh, "swap-1"))

            signer.swaps["swap-1"]["recovery"]["mnemonic"] = "one two three"
            with state._lock:
                with self.assertRaises(LightConfigError):
                    state.persist(signer)
            kept = LightState(config, store_path=path)
            again = Signer()
            with kept._lock:
                kept.restore(signer.owner, again)
            self.assertNotIn("mnemonic", again.swaps["swap-1"]["recovery"])

    def test_disconnect_returns_the_trade_to_the_same_connection(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "light-swaps.json")
            config = load_config(
                {
                    "listen": "127.0.0.1:9",
                    "nostr_relays": ["wss://relay.example/"],
                    "coins": {"btc": {"backend": "electrum", "electrum": ["electrum.example:50002"]}},
                }
            )
            sent = []
            state = LightState(config, sender=lambda url, frame: sent.append(frame), store_path=path)
            owner = "aa" * 32
            first = Signer()
            with state._lock:
                state.bind(owner, first)
                state.signers["live"] = first
                first.swaps["trade-1"] = {
                    "id": "trade-1",
                    "state": "pending",
                    "offer_id": "offer",
                    "side": "buy",
                    "amount": "0.1",
                    "coin": "btc",
                    "price": "1",
                    "detail": "open",
                    "recovery": {"address": "bc1qexample"},
                }
                state.persist(first)
                state.disconnect(first)
            self.assertNotIn("live", state.signers)
            self.assertIn("trade-1", state.users[owner]["swaps"])

            again = Signer()
            other = Signer()
            with state._lock:
                state.bind(owner, again)
                state.bind("bb" * 32, other)
            self.assertIn("trade-1", again.swaps)
            self.assertNotIn("trade-1", other.swaps)

            event = _event()
            with state._lock:
                state.enqueue(again, "trade-1", event)
                with self.assertRaises(LightConfigError):
                    state.enqueue(other, "trade-1", _event(id="12" * 32))
            result = state.flush_outbox(owner)
            self.assertTrue(result["forwarded"])
            self.assertEqual(again.sent["trade-1"], [event["id"]])
            self.assertEqual(sent[0][:8], '["EVENT"')
            self.assertEqual(other.outbox, {})

            state.sender = lambda url, frame: (_ for _ in ()).throw(RuntimeError("relay down"))
            held = _event(id="34" * 32)
            with state._lock:
                state.enqueue(again, "trade-1", held)
            refused = state.flush_outbox(owner)
            self.assertFalse(refused["forwarded"])
            self.assertEqual([item["id"] for item in again.outbox["trade-1"]], [held["id"]])

            restarted = LightState(config, store_path=path)
            revived = Signer()
            stranger = Signer()
            with restarted._lock:
                restarted.restore(owner, revived)
                restarted.restore("bb" * 32, stranger)
            self.assertEqual(revived.swaps["trade-1"]["recovery"]["address"], "bc1qexample")
            self.assertEqual(revived.sent["trade-1"], [event["id"]])
            self.assertEqual([item["id"] for item in revived.outbox["trade-1"]], [held["id"]])
            self.assertEqual(stranger.swaps, {})


class ScaleTests(unittest.TestCase):
    def test_users_do_not_share_a_file_or_a_cursor(self):
        from basicswap.light.inbox import Inbox

        with tempfile.TemporaryDirectory() as directory:
            config = load_config(
                {
                    "listen": "127.0.0.1:9",
                    "coins": {"btc": {"backend": "electrum", "electrum": ["electrum.example:50002"]}},
                }
            )
            state = LightState(config, store_path=directory)
            one = Signer()
            two = Signer()
            with state._lock:
                state.bind("aa" * 32, one)
                state.bind("bb" * 32, two)
                one.swaps["t1"] = {"id": "t1", "state": "pending", "recovery": {"address": "bc1qone"}}
                two.swaps["t2"] = {"id": "t2", "state": "pending", "recovery": {"address": "bc1qtwo"}}
                state.persist(one)
                state.persist(two)
            self.assertTrue(os.path.isfile(os.path.join(directory, "aa" * 32 + ".json")))
            self.assertTrue(os.path.isfile(os.path.join(directory, "bb" * 32 + ".json")))
            again = LightState(config, store_path=directory)
            fresh = Signer()
            with again._lock:
                again.restore("aa" * 32, fresh)
            self.assertIn("t1", fresh.swaps)
            self.assertNotIn("t2", fresh.swaps)

        box = Inbox(limit=3)
        box.add("e1", "a")
        box.add("e2", "b")
        self.assertEqual([item["id"] for item in box.take("user-a")], ["e1", "e2"])
        self.assertEqual(box.take("user-a"), [])
        self.assertEqual([item["id"] for item in box.take("user-b")], ["e1", "e2"])
        box.add("e3", "c")
        box.add("e4", "d")
        self.assertEqual([item["id"] for item in box.take("user-a")], ["e3", "e4"])
        self.assertEqual([item["id"] for item in box.take("user-b")], ["e3", "e4"])


class CoinTests(unittest.TestCase):
    def test_connor_groups_the_book_coins(self):
        from basicswap.light.coins import kind, pair_ready, type_byte, uses_unified

        self.assertTrue(uses_unified("xbt"))
        self.assertFalse(uses_unified("btc"))
        self.assertFalse(uses_unified("ltc"))
        self.assertEqual(type_byte("xbt"), 0x21)
        self.assertEqual(type_byte("btc"), 1)
        self.assertEqual(type_byte("ltc"), 1)
        self.assertEqual(kind("xmr"), "scriptless")
        self.assertEqual(kind("eth"), "evm")
        self.assertEqual(kind("arc"), "evm")
        self.assertEqual(kind("bch"), "bch")
        self.assertTrue(pair_ready("btc", "xbt"))
        self.assertTrue(pair_ready("xbt", "ltc"))
        self.assertFalse(pair_ready("xmr", "xbt"))
        self.assertFalse(pair_ready("eth", "xbt"))
        self.assertFalse(pair_ready("bch", "xbt"))
        from basicswap.light.connor import contract_sighash
        from basicswap.light.sighash import bip143, unified
        raw = bytes.fromhex(
            "020000000130a720f78053e0f11191c18ea2e564ac764ab0a16884b9f5115e8214d9d056e0"
            "0000000000fdffffff0188c2000000000000160014333333333333333333333333333333333333333300000000"
        )
        script = bytes.fromhex(
            "522102466d7fcae563e5cb09a0d1870bb580344804617879a14949cf22285f1bae3f27"
            "21034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa52ae"
        )
        xbt_digest, xbt_type = contract_sighash("xbt", raw, script, 50000)
        btc_digest, btc_type = contract_sighash("btc", raw, script, 50000)
        self.assertEqual(xbt_type, 0x21)
        self.assertEqual(btc_type, 1)
        ltc_digest, ltc_type = contract_sighash("ltc", raw, script, 50000)
        self.assertEqual(ltc_type, 1)
        self.assertEqual(ltc_digest, btc_digest)
        from basicswap.light.connor import wallet_sighashes
        program = bytes.fromhex("751e76e8199196d454941c45d1b3a323f1433bd6")
        change = b"\x00\x14" + program
        dest = b"\x00\x14" + bytes.fromhex("33" * 20)
        utxos = [
            {"txid": "ab" * 32, "vout": 1, "value": 30000, "height": 10},
            {"txid": "cd" * 32, "vout": 2, "value": 40000, "height": 11},
        ]
        paid = build_payment(utxos, 50000, dest, change, True)
        script_code = b"\x76\xa9\x14" + program + b"\x88\xac"
        rows = [
            {
                "address": "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
                "value": item["value"],
                "txid": item["txid"],
                "vout": item["vout"],
            }
            for item in paid["sighashes"]
        ]
        digests, pay_type = wallet_sighashes("xbt", paid["raw"], script_code, rows)
        self.assertEqual(pay_type, 0x21)
        self.assertEqual([item["sighash"] for item in paid["sighashes"]], [item.hex() for item in digests])
        from basicswap.light.connor import sum_pubkeys
        left = bytes.fromhex("034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa")
        right = bytes.fromhex("02466d7fcae563e5cb09a0d1870bb580344804617879a14949cf22285f1bae3f27")
        self.assertEqual(
            sum_pubkeys("xbt", left, right).hex(),
            "023c72addb4fdf09af94f0c94d7fe92a386a7e70cf8a1d85916386bb2535c7b1b1",
        )
        from basicswap.light.connor import verify_adaptor_tx
        known_ct = bytes.fromhex(
            "02846cfa14187955f3314b92e54688a68b27928188bdd654c5851319d0b904f26b"
            "02c7f8ff8d7288c0af46feb738512a311b095925917f8094107670d4c80888e2d8"
            "00caed3fc8de5605a4301b8499a92731b8c615e417bd54547b5680e9337462b902"
            "e94149cc89825d76a14bd236a5368145197c9c413cb9a34f3026151bc198e00603"
            "9e3cef673180fe0022aec537b9e41f344617cce6cb3c6f988f235ab3a2fa51da87"
            "0a5deaac0ccc8f3268b2fed25ff73d626f01430fd7996366afbb66c0ded855"
        )
        self.assertFalse(verify_adaptor_tx("btc", raw, script, known_ct, left, right, 50000))
        from basicswap.light.connor import payment_fee
        fee = payment_fee("xbt", paid["raw"], 1010)
        self.assertGreater(fee, 0)
        self.assertLess(fee, 2000)
        rebuilt = build_payment(utxos, 50000, dest, change, True, fee)
        self.assertEqual(payment_fee("xbt", rebuilt["raw"], 1010), fee)
        self.assertIn(dest.hex(), rebuilt["raw"])

    def test_his_claim_check_accepts_the_fee_he_expects(self):
        import struct
        from basicswap.light.chain import txid_of
        from basicswap.light.connor import check_claim
        from basicswap.light.locktx import build_lock, p2wpkh, p2wsh, refund_script
        kal = bytes.fromhex("02" + "11" * 32)
        kaf = bytes.fromhex("03" + "22" * 32)
        built = build_lock(
            [{"txid": "ab" * 32, "vout": 1, "value": 100000, "height": 10}],
            50000, kal, kaf, bytes.fromhex("0014" + "33" * 20), False,
        )
        script = refund_script(kal, kaf, 4194361)
        dest = p2wsh(script)
        version = struct.pack("<i", 2)
        vin = bytes.fromhex(txid_of(built["raw"]))[::-1] + struct.pack("<I", 0) + b"\x00" + struct.pack("<I", 4194361)
        refund = version + b"\x01" + vin + b"\x01" + struct.pack("<q", 50000 - 152) + bytes((len(dest),)) + dest + b"\x00" * 4
        pay_us = p2wpkh(kaf)
        svin = bytes.fromhex(txid_of(built["raw"]))[::-1] + struct.pack("<I", 0) + b"\x00" + struct.pack("<I", 0)
        spend = version + b"\x01" + svin + b"\x01" + struct.pack("<q", 50000 - 164) + bytes((len(pay_us),)) + pay_us + b"\x00" * 4
        check_claim("btc", spend, built["raw"], bytes.fromhex(built["lock_script"]), pay_us[2:], 1010, refund)
        with self.assertRaises(LightConfigError):
            check_claim("btc", spend, built["raw"], bytes.fromhex(built["lock_script"]), pay_us[2:], 1010, "")

    def test_his_verifier_accepts_the_lock_and_refund(self):
        import struct
        from basicswap.light.chain import txid_of
        from basicswap.light.connor import check_accept
        from basicswap.light.locktx import build_lock, p2wsh, refund_script
        kal = bytes.fromhex("02" + "11" * 32)
        kaf = bytes.fromhex("03" + "22" * 32)
        built = build_lock(
            [{"txid": "ab" * 32, "vout": 1, "value": 100000, "height": 10}],
            50000, kal, kaf, bytes.fromhex("0014" + "33" * 20), False,
        )
        script = refund_script(kal, kaf, 4194361)
        dest = p2wsh(script)
        version = struct.pack("<i", 2)
        vin = bytes.fromhex(txid_of(built["raw"]))[::-1] + struct.pack("<I", 0) + b"\x00" + struct.pack("<I", 4194361)
        refund = version + b"\x01" + vin + b"\x01" + struct.pack("<q", 50000 - 152) + bytes((len(dest),)) + dest + b"\x00" * 4
        spend_dest = bytes.fromhex("0014" + "44" * 20)
        svin = bytes.fromhex(txid_of(refund.hex()))[::-1] + struct.pack("<I", 0) + b"\x00" + struct.pack("<I", 1)
        spend = version + b"\x01" + svin + b"\x01" + struct.pack("<q", (50000 - 152) - 152) + bytes((len(spend_dest),)) + spend_dest + b"\x00" * 4
        # The leader signature is checked by his class. This fixture is signed for a different transaction,
        # so the structure can pass only after a signature for this refund exists. Ask his verifier and
        # require a signature failure, which means the lock and the scripts were accepted far enough to verify.
        with self.assertRaises(LightConfigError) as caught:
            check_accept(
                "btc", built["raw"], bytes.fromhex(built["lock_script"]), refund, script, spend,
                kal, kaf, b"\x30\x06\x02\x01\x01\x02\x01\x01\x01", 50000, 1010, 4194361, 4194361,
            )
        self.assertIn("signature", str(caught.exception).lower())


class BidMessageTests(unittest.TestCase):
    def test_xbt_bid_uses_the_node_message(self):
        from basicswap.light.bidmsg import amounts_for_offer, bid_payload, particl_address, proof_hash

        offer_id = bytes.fromhex("11" * 28)
        pkaf = bytes.fromhex("02" + "11" * 32)
        spend = bytes.fromhex("03" + "22" * 32)
        proof = b"\x44" * 64
        payload = bid_payload(offer_id, 100000, 50000, pkaf, spend, proof, b"\x33" * 20, "nostr")
        self.assertEqual(payload[0], 5)
        self.assertGreater(len(payload), 40)
        self.assertIn(b"\x3a\x20" + b"\xa5" * 32, payload)
        import sys
        sys.path.append("/mnt/Apps/src/basicswap")
        from basicswap.messages_npb import XmrBidMessage
        parsed = XmrBidMessage()
        parsed.from_bytes(payload[1:])
        self.assertEqual(parsed.kbvf, b"\xa5" * 32)
        self.assertEqual(parsed.dest_af, b"\x33" * 20)
        secret = bytes.fromhex("11" * 32)
        marker = "3a20" + ("a5" * 32)
        plain = payload.hex()
        self.assertEqual(plain.lower().count(marker), 1)
        at = plain.lower().index(marker)
        spliced = bytes.fromhex(plain[:at] + "3a20" + secret.hex() + plain[at + len(marker):])
        opened = XmrBidMessage(init_all=False)
        opened.from_bytes(spliced[1:])
        self.assertEqual(opened.kbvf, secret)
        self.assertEqual(opened.pkaf, pkaf)
        self.assertEqual(opened.offer_msg_id, offer_id)
        self.assertEqual(opened.amount, 100000)
        self.assertEqual(opened.amount_to, 50000)
        self.assertEqual(opened.dest_af, b"\x33" * 20)
        self.assertEqual(opened.kbsf_dleag, spend + proof)
        self.assertEqual(opened.message_nets, "nostr")
        from basicswap.light.bidmsg import sigs_payload
        reply = sigs_payload(offer_id, b"\xab" * 196, b"\x30\x06\x02\x01\x01\x02\x01\x01")
        self.assertFalse(reply.hex().lower().startswith("05"))
        self.assertNotIn(marker, reply.hex().lower())
        self.assertEqual(parsed.protocol_version, 10)
        self.assertEqual(parsed.time_valid, 3600)
        self.assertEqual(
            particl_address(bytes.fromhex("02466d7fcae563e5cb09a0d1870bb580344804617879a14949cf22285f1bae3f27")),
            "PfW2EuEf5KPbXo6g68XsR83osk41ktSeBx",
        )
        amounts_for_offer(100000, 50000, 100000, 50000, False, 100000)
        with self.assertRaises(LightConfigError):
            amounts_for_offer(100000, 40000, 100000, 50000, True, 1)
        with self.assertRaises(LightConfigError):
            bid_payload(offer_id, 100000, 50000, pkaf, spend, proof, b"\x33" * 20, "nostr", 60)
        with self.assertRaises(LightConfigError):
            bid_payload(offer_id, 100000, 50000, pkaf, spend, proof, b"bc1qexample", "nostr")
        self.assertEqual(len(proof_hash(spend, offer_id)), 32)
        with self.assertRaises(LightConfigError):
            bid_payload(offer_id, 1, 1, pkaf, spend, b"\x01" * 63, b"bc1q", "nostr")

    def test_accept_keeps_the_leader_refund_signature(self):
        import sys

        sys.path.append("/mnt/Apps/src/basicswap")
        from basicswap.messages_npb import XmrBidAcceptMessage
        from basicswap.light.bidmsg import read_accept
        from basicswap.light.server import _save_reply

        message = XmrBidAcceptMessage(
            bid_msg_id=b"\x11" * 28,
            pkal=bytes.fromhex("02" + "11" * 32),
            kbvl=b"\x22" * 32,
            kbsl_dleag=bytes.fromhex("03" + "33" * 32) + b"\x44" * 64,
            a_lock_tx=b"\x01" * 10,
            a_lock_tx_script=b"\x52",
            a_lock_refund_tx=bytes.fromhex("00"),
            a_lock_refund_tx_script=b"\x53",
            a_lock_refund_spend_tx=b"\x03" * 10,
            al_lock_refund_tx_sig=bytes.fromhex("300602010102010121"),
        )
        fields = read_accept(bytes((7,)) + message.to_bytes())
        self.assertEqual(fields["al_lock_refund_tx_sig"].hex(), "300602010102010121")
        self.assertEqual(fields["kbvl"], b"\x22" * 32)
        self.assertEqual(len(pubkey_from_scalar(fields["kbvl"])), 33)
        with self.assertRaises(LightConfigError):
            pubkey_from_scalar(b"\xff" * 32)
        with self.assertRaises(LightConfigError):
            pubkey_from_scalar(b"\x00" * 32)

        utxo = {"txid": "ab" * 32, "vout": 1, "value": 100000, "height": 10}
        built = build_lock(
            [utxo],
            50000,
            bytes.fromhex("02" + "11" * 32),
            bytes.fromhex("03" + "22" * 32),
            bytes.fromhex("0014" + "33" * 20),
            False,
        )
        tracked = {
            "bid_msg_id": "11" * 28,
            "receive_coin": "xbt",
            "adaptor_ct": "ab" * 196,
            "their_refund_tx": built["raw"],
            "their_lock_script": "51",
            "leader_refund_sig": "300602010102010121",
        }
        _save_reply(tracked, bytes.fromhex("300602010102010101"))
        self.assertNotIn("signed_tx", tracked)
        self.assertNotIn("reply_plain", tracked)
        self.assertIn("did not verify", tracked["detail"])
        tracked["pkaf"] = "034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa"
        tracked["adaptor_enc_pub"] = "02466d7fcae563e5cb09a0d1870bb580344804617879a14949cf22285f1bae3f27"
        tracked["adaptor_msg"] = "33" * 32
        tracked["recv_sats"] = 50000
        tracked["adaptor_ct"] = (
            "02846cfa14187955f3314b92e54688a68b27928188bdd654c5851319d0b904f26b"
            "02c7f8ff8d7288c0af46feb738512a311b095925917f8094107670d4c80888e2d8"
            "00caed3fc8de5605a4301b8499a92731b8c615e417bd54547b5680e9337462b902"
            "e94149cc89825d76a14bd236a5368145197c9c413cb9a34f3026151bc198e00603"
            "9e3cef673180fe0022aec537b9e41f344617cce6cb3c6f988f235ab3a2fa51da87"
            "0a5deaac0ccc8f3268b2fed25ff73d626f01430fd7996366afbb66c0ded855"
        )
        _save_reply(tracked, bytes.fromhex("300602010102010101"))
        self.assertNotIn("signed_tx", tracked)
        self.assertNotIn("reply_plain", tracked)
        self.assertIn("refund signature", tracked["detail"])


class ChainTests(unittest.TestCase):
    def test_signed_lock_keeps_its_txid_and_is_watched(self):
        utxo = {"txid": "ab" * 32, "vout": 1, "value": 100000, "height": 10}
        ours = bytes.fromhex("02" + "11" * 32)
        theirs = bytes.fromhex("03" + "22" * 32)
        change = b"\x00\x14" + b"\x33" * 20
        built = build_lock([utxo], 50000, ours, theirs, change, False)
        signature = "300602010102010101"
        signed, txid = assemble_signed_tx(built["raw"], ours.hex(), [{"index": 0, "sig": signature}])
        self.assertEqual(txid, txid_of(built["raw"]))
        self.assertIn("0001", signed[8:12])
        self.assertNotEqual(signed, built["raw"])

        seen = []

        def network(action, coin, payload):
            seen.append((action, coin))
            if action == "broadcast":
                return txid
            return {"found": True, "confirmations": 2}

        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "light-swaps.json")
            config = load_config(
                {
                    "listen": "127.0.0.1:9",
                    "coins": {"btc": {"backend": "electrum", "electrum": ["electrum.example:50002"]}},
                }
            )
            state = LightState(config, store_path=path, network=network)
            signer = Signer()
            with state._lock:
                state.bind("aa" * 32, signer)
                signer.swaps["trade-1"] = {
                    "id": "trade-1",
                    "state": "approved",
                    "offer_id": "offer",
                    "side": "buy",
                    "amount": "0.1",
                    "coin": "BTC",
                    "price": "1",
                    "detail": "signed",
                    "signed_tx": signed,
                    "txid": txid,
                    "recovery": {"pay_coin": "btc", "tx": built["raw"], "our_pubkey": ours.hex()},
                }
                state.persist(signer)
            self.assertEqual(state.walk_once(), 0)
            self.assertEqual(seen, [("broadcast", "btc")])
            self.assertTrue(signer.swaps["trade-1"]["broadcast"])
            self.assertEqual(state.walk_once(), 0)
            self.assertEqual(seen[1], ("watch", "btc"))
            self.assertEqual(signer.swaps["trade-1"]["confirmations"], 2)
            self.assertIn("2 confirmations", signer.swaps["trade-1"]["detail"])

            refused = LightState(
                config,
                store_path=os.path.join(directory, "other.json"),
                network=lambda action, coin, payload: (_ for _ in ()).throw(BackendError("bad-txns-in-belowout")),
            )
            who = Signer()
            with refused._lock:
                refused.bind("cc" * 32, who)
                who.swaps["trade-2"] = dict(signer.swaps["trade-1"])
                who.swaps["trade-2"]["id"] = "trade-2"
                who.swaps["trade-2"]["broadcast"] = False
            refused.walk_once()
            self.assertFalse(who.swaps["trade-2"].get("broadcast"))
            self.assertIn("refused", who.swaps["trade-2"]["detail"])
            refused.walk_once()
            self.assertEqual(who.swaps["trade-2"]["broadcast_refused"], "bad-txns-in-belowout")


class LockTxTests(unittest.TestCase):
    def test_lock_is_unsigned_and_has_one_sighash_per_input(self):
        utxo = {"txid": "ab" * 32, "vout": 1, "value": 100000, "height": 10}
        built = build_lock(
            [utxo],
            50000,
            bytes.fromhex("02" + "11" * 32),
            bytes.fromhex("03" + "22" * 32),
            bytes.fromhex("0014" + "33" * 20),
            unified=True,
        )
        self.assertTrue(built["raw"].startswith("02000000"))
        self.assertEqual(len(built["sighashes"]), 1)
        self.assertEqual(built["sighashes"][0]["type"], 0x21)
        self.assertEqual(len(built["sighashes"][0]["sighash"]), 64)
        self.assertGreater(built["change"], 0)

    def test_payment_goes_to_the_shared_key(self):
        ours = bytes.fromhex("034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa")
        theirs = bytes.fromhex("02466d7fcae563e5cb09a0d1870bb580344804617879a14949cf22285f1bae3f27")
        shared = add_pubkeys(ours, theirs)
        self.assertEqual(shared.hex(), "023c72addb4fdf09af94f0c94d7fe92a386a7e70cf8a1d85916386bb2535c7b1b1")
        dest = p2wpkh(shared)
        self.assertEqual(len(dest), 22)
        self.assertEqual(dest[:2], b"\x00\x14")
        utxo = {"txid": "ab" * 32, "vout": 1, "value": 100000, "height": 10}
        built = build_payment([utxo], 50000, dest, bytes.fromhex("0014" + "33" * 20), False)
        self.assertIn(dest.hex(), built["raw"])
        self.assertEqual(built["lock_script"], "")
        self.assertEqual(len(built["sighashes"]), 1)
        self.assertTrue(p2wpkh(bytes.fromhex("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")).hex().endswith("751e76e8199196d454941c45d1b3a323f1433bd6"))

    def test_adaptor_verifies_and_the_shared_output_can_be_spent_back(self):
        sign_pub = bytes.fromhex("034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa")
        enc_pub = bytes.fromhex("02466d7fcae563e5cb09a0d1870bb580344804617879a14949cf22285f1bae3f27")
        message = bytes.fromhex("33" * 32)
        ciphertext = bytes.fromhex(
            "02846cfa14187955f3314b92e54688a68b27928188bdd654c5851319d0b904f26b"
            "02c7f8ff8d7288c0af46feb738512a311b095925917f8094107670d4c80888e2d8"
            "00caed3fc8de5605a4301b8499a92731b8c615e417bd54547b5680e9337462b902"
            "e94149cc89825d76a14bd236a5368145197c9c413cb9a34f3026151bc198e00603"
            "9e3cef673180fe0022aec537b9e41f344617cce6cb3c6f988f235ab3a2fa51da87"
            "0a5deaac0ccc8f3268b2fed25ff73d626f01430fd7996366afbb66c0ded855"
        )
        self.assertTrue(verify_adaptor(sign_pub, enc_pub, message, ciphertext))
        broken = bytearray(ciphertext)
        broken[10] ^= 1
        self.assertFalse(verify_adaptor(sign_pub, enc_pub, message, bytes(broken)))

        shared = add_pubkeys(sign_pub, enc_pub)
        utxo = {"txid": "ab" * 32, "vout": 1, "value": 100000, "height": 10}
        change = bytes.fromhex("0014" + "33" * 20)
        paid = build_payment([utxo], 50000, p2wpkh(shared), change, False)
        spend = build_shared_spend(txid_of(paid["raw"]), 0, 50000, shared, change, False)
        self.assertEqual(len(spend["sighash"]), 64)
        self.assertEqual(spend["type"], 1)
        self.assertIn(change.hex(), spend["raw"])
        signed = add_witness(spend["raw"], [b"", b"\x30\x02", b"\x30\x06\x02\x01\x01", b"\x51"])
        self.assertEqual(witness_item(signed, 2), b"\x30\x06\x02\x01\x01")
        prompt = refund_prompt(
            {
                "id": "trade",
                "pay_coin": "btc",
                "amount": "0.0005",
                "adaptor_ct": "ab" * 196,
                "refund_spend_raw": spend["raw"],
                "refund_sighash": spend["sighash"],
                "refund_sighash_type": 1,
                "their_spend_pub": enc_pub.hex(),
                "recovery": {"address": "bc1qexample"},
            },
            "30" + "02" * 8,
        )
        self.assertEqual(prompt["purpose"], "refund")
        self.assertEqual(prompt["shared_spend"]["sighash"], spend["sighash"])
        self.assertNotIn("signed_tx", prompt)

    def test_a_bad_maker_lock_is_refused(self):
        pub = bytes.fromhex("02466d7fcae563e5cb09a0d1870bb580344804617879a14949cf22285f1bae3f27")
        other = bytes.fromhex("034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa")
        message = bytes.fromhex("11" * 32)
        der = bytes.fromhex(
            "3045022100b9f0bb08640d3c1c00761cdd0121209268f6fd3816bc98b9e6f3cc77bf82b698"
            "022012ac7a61788a0fdc0e19180f14c945a8e1088a27d92a74dce81c0981fb644744"
        )
        self.assertTrue(verify_sig(pub, message, der))
        broken = bytearray(der)
        broken[-1] ^= 1
        self.assertFalse(verify_sig(pub, message, bytes(broken)))
        proof = bytes.fromhex(
            "02466d7fcae563e5cb09a0d1870bb580344804617879a14949cf22285f1bae3f27"
            "20d00ffa34f87a31047805e8d3e2306c5eb678ce038fca738a2adc7d666931df78"
            "231f21b47ff09b0ede10bfdd13988fadf4e639e6e39795984eeb79626b96ea"
        )
        self.assertTrue(verify_key_proof(proof, "proof kbsl owned for swap", b"\x11" * 28))
        self.assertFalse(verify_key_proof(proof, "proof kbsl owned for swap", b"\x12" * 28))

        change = bytes.fromhex("0014" + "33" * 20)
        utxo = {"txid": "ab" * 32, "vout": 1, "value": 100000, "height": 10}
        built = build_lock([utxo], 50000, pub, other, change, False)
        script = bytes.fromhex(built["lock_script"])
        self.assertEqual(check_their_lock(built["raw"], script, pub, other, 50000), 0)
        with self.assertRaises(LightConfigError):
            check_their_lock(built["raw"], script, pub, other, 49999)
        with self.assertRaises(LightConfigError):
            check_their_lock(built["raw"], script, other, pub, 50000)
        refund = bytes.fromhex(
            "020000000130a720f78053e0f11191c18ea2e564ac764ab0a16884b9f5115e8214d9d056e0"
            "0000000000fdffffff0188c2000000000000160014333333333333333333333333333333333333333300000000"
        )
        leader = bytes.fromhex(
            "30440220769471635fa6be8ccf170cf6fb1bf4d2847c6c4778f62cb84a7b8249e858bfb4"
            "022062cb4e0f20b9347ac4323cd07b3970b36ac35a657bb0f9d9e7ea4693c1c0e15901"
        )
        check_leader_refund(refund, built["raw"], script, pub, leader, False)
        with self.assertRaises(LightConfigError):
            check_leader_refund(refund, built["raw"], script, other, leader, False)
        ours = p2wpkh(other)
        good = (
            "0200000001" + bytes.fromhex(txid_of(built["raw"]))[::-1].hex()
            + "00000000000000000001" + (49000).to_bytes(8, "little").hex()
            + "16" + ours.hex() + "00000000"
        )
        check_claim_spend(good, txid_of(built["raw"]), 0, ours, 50000)
        with self.assertRaises(LightConfigError):
            check_claim_spend(good, "ab" * 32, 0, ours, 50000)
        with self.assertRaises(LightConfigError):
            check_claim_spend(good, txid_of(built["raw"]), 0, p2wpkh(pub), 50000)
        script_refund = refund_script(pub, other, 48)
        self.assertEqual(check_refund_script(script_refund, pub, other), 48)
        with self.assertRaises(LightConfigError):
            check_refund_script(script_refund, other, pub)
        refund_out = p2wsh(script_refund)
        refund_pay = (
            "0200000001" + bytes.fromhex(txid_of(built["raw"]))[::-1].hex()
            + "0000000000fdffffff01" + (48000).to_bytes(8, "little").hex()
            + bytes((len(refund_out),)).hex() + refund_out.hex() + "00000000"
        )
        self.assertEqual(check_refund_output(refund_pay, script_refund, pub, other, 50000), 48)
        spend_back = (
            "0200000001" + bytes.fromhex(txid_of(refund_pay))[::-1].hex()
            + "00000000000100000001" + (47000).to_bytes(8, "little").hex()
            + "16" + ours.hex() + "00000000"
        )
        check_refund_spend_tx(spend_back, refund_pay)
        with self.assertRaises(LightConfigError):
            check_refund_spend_tx(spend_back, built["raw"])
        lengths = [0, 72, 72, 71]
        extra = 1 + sum(1 + n for n in lengths) + 2
        vsize = (180 * 4 + extra + 3) // 4
        fee = (15 * vsize + 999) // 1000
        fee_matches(fee, 180, lengths, 15)
        with self.assertRaises(LightConfigError):
            fee_matches(1, 180, lengths, 15)
        with self.assertRaises(LightConfigError):
            check_leader_refund(refund, built["raw"], script, pub, leader, False, 48)
        live_csv = 4194361
        self.assertEqual(check_refund_script(refund_script(pub, other, live_csv), pub, other), live_csv)
        leader = bytes.fromhex("02a8397a935f0dfceba6ba9618f6451ef4d80637abf4e6af2669fbc9de6a8fd2ac")
        leader_proof = bytes.fromhex(
            "02a8397a935f0dfceba6ba9618f6451ef4d80637abf4e6af2669fbc9de6a8fd2ac"
            "7c158011bf43dd8e3eec1733da17d36d07d141a0f8260c4a9d6a943320cf932307"
            "3c0b50e99d68e9171d724be5170a50bf92e54defc321b300992060c2ba84c0"
        )
        self.assertTrue(verify_key_proof(leader_proof, "proof key owned for swap", b"\x11" * 28))
        self.assertFalse(verify_key_proof(leader_proof, "proof key owned for swap", b"\x12" * 28))
        built = build_lock([utxo], 50000, leader, other, change, False)
        script = bytes.fromhex(built["lock_script"])
        claim_value = 50000 - 164
        claim_good = (
            "0200000001" + bytes.fromhex(txid_of(built["raw"]))[::-1].hex()
            + "00000000000000000001" + claim_value.to_bytes(8, "little").hex()
            + "16" + ours.hex() + "00000000"
        )
        refund_live = refund_script(leader, other, 4194361)
        refund_dest = p2wsh(refund_live)
        refund_tx = (
            "0200000001" + bytes.fromhex(txid_of(built["raw"]))[::-1].hex()
            + "0000000000" + (4194361).to_bytes(4, "little").hex()
            + "01" + (50000 - 152).to_bytes(8, "little").hex()
            + bytes((len(refund_dest),)).hex() + refund_dest.hex() + "00000000"
        )
        claim_swap = {
            "id": "trade",
            "their_lock_ok": True,
            "spend_tx": claim_good,
            "release_esig": "ab" * 196,
            "their_lock_script": script.hex(),
            "their_lock_tx": built["raw"],
            "their_refund_tx": refund_tx,
            "a_fee_rate": 1010,
            "their_lock_txid": txid_of(built["raw"]),
            "their_lock_vout": 0,
            "pkaf": other.hex(),
            "recv_sats": 50000,
            "receive_coin": "xbt",
            "pay_coin": "btc",
            "amount": "0.0005",
            "bid_msg_id": "11" * 28,
            "kal_sig": leader_proof.hex(),
            "recovery": {"address": "bc1q", "their_pubkey": leader.hex()},
        }
        prompt = _claim_prompt(claim_swap)
        self.assertIsNotNone(prompt)
        self.assertEqual(prompt["coin"], "xbt")
        self.assertEqual(prompt["adaptor_open"]["coin"], "btc")
        wrong_key = dict(claim_swap)
        wrong_key["recovery"] = {"address": "bc1q", "their_pubkey": other.hex()}
        self.assertIsNone(_claim_prompt(wrong_key))
        self.assertIn("not their lock key", wrong_key["claim_error"])
        missing = dict(claim_swap)
        missing["kal_sig"] = ""
        self.assertIsNone(_claim_prompt(missing))
        self.assertIn("missing", missing["claim_error"])

    def test_a_sealed_bid_keeps_its_message_id(self):
        import base64

        raw = bytearray(range(120))
        raw[11:19] = (123456789).to_bytes(8, "little")
        msgid = smsg_msgid(bytes(raw))
        self.assertEqual(len(msgid), 28)
        self.assertEqual(msgid[:8], (123456789).to_bytes(8, "big"))
        event = {"content": base64.b64encode(bytes(raw)).decode()}
        self.assertEqual(event_msgid(event), msgid)
        with self.assertRaises(LightConfigError):
            event_msgid({"content": "sealed"})
        named = {"bid_msg_id": msgid.hex(), "sealed_event": {"id": "1"}, "recovery": {}}
        other = {"bid_msg_id": "22" * 28, "sealed_event": {"id": "2"}, "recovery": {}}
        blank = {"sealed_event": {"id": "3"}, "recovery": {}}
        self.assertIs(named, _swap_for_bid({"a": named, "b": other, "c": blank}, msgid))
        self.assertIsNone(_swap_for_bid({"a": named, "c": blank}, b"\x33" * 28))
        self.assertIs(blank, _swap_for_bid({"c": blank}, b"\x33" * 28))
        maker = "PfW2EuEf5KPbXo6g68XsR83osk41ktSeBx"
        maker_pk = "02466d7fcae563e5cb09a0d1870bb580344804617879a14949cf22285f1bae3f27"
        self.assertTrue(_from_maker({"maker": ""}, {}))
        self.assertFalse(_from_maker({"maker": maker}, {}))
        self.assertTrue(_from_maker({"maker": maker}, {"from_pub": maker_pk}))
        self.assertFalse(_from_maker({"maker": maker}, {"from_pub": "034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa"}))
        with tempfile.TemporaryDirectory() as directory:
            store = SwapStore(directory)
            with self.assertRaises(LightConfigError):
                store.write("aa" * 32, {"trade": {"kbvl": "11" * 32}}, {}, {})


class RelayOkTests(unittest.TestCase):
    def test_a_bid_counts_as_sent_only_after_the_relay_accepts_it(self):
        event_id = "ab" * 32
        self.assertIsNone(read_ok('["NOTICE","hello"]', event_id))
        self.assertTrue(read_ok(json.dumps(["OK", event_id, True, ""]), event_id))
        self.assertIsNone(read_ok(json.dumps(["OK", "cd" * 32, True, ""]), event_id))
        with self.assertRaises(NostrLinkError):
            read_ok(json.dumps(["OK", event_id, False, "blocked"]), event_id)
        self.assertTrue(read_ok('["NOTICE","hi"]\n' + json.dumps(["OK", event_id, True, ""]), event_id))


class CoinbaseTests(unittest.TestCase):
    def test_immature_xbt_coinbase_is_locked(self):
        tip = 100000
        parts = split_coinbase(
            [
                {"amount": 1.0, "height": tip, "coinbase": True},
                {"amount": 2.0, "height": tip - 30000, "coinbase": True},
                {"amount": 0.5, "height": tip - 10, "coinbase": False},
            ],
            tip,
            "xbt",
        )
        self.assertEqual(parts["locked"], 1.0)
        self.assertEqual(parts["spendable"], 2.5)
        self.assertEqual(parts["pending"], 0.0)
        mempool = split_coinbase([{"amount": 0.00075, "height": 0, "txid": "aa"}], tip, "btc")
        self.assertEqual(mempool["spendable"], 0.0)
        self.assertEqual(mempool["pending"], 0.00075)
        self.assertEqual(mempool["txs"][0]["state"], "pending")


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


class SendTests(unittest.TestCase):
    def _config(self, send):
        return load_config(
            {
                "listen": "127.0.0.1:9",
                "send": send,
                "nostr_relays": ["wss://relay.example"],
                "coins": {
                    "btc": {"backend": "local", "rpc_url": "http://node.invalid/"},
                    "xbt": {"backend": "local", "rpc_url": "http://node.invalid/"},
                },
            }
        )

    def _open(self, state, signer):
        with state._lock:
            state.bind("aa" * 32, signer)
            signer.swaps["trade"] = {
                "id": "trade",
                "state": "approved",
                "pay_coin": "btc",
                "receive_coin": "xbt",
                "recovery": {"address": "bc1q", "pay_coin": "btc"},
            }
            state.persist(signer)

    def test_send_off_keeps_the_sealed_bid(self):
        with tempfile.TemporaryDirectory() as directory:
            state = LightState(self._config(False), store_path=os.path.join(directory, "users"))
            signer = Signer()
            self._open(state, signer)
            self.assertFalse(state.note_sealed(signer, "trade", _event()))
            self.assertEqual(signer.outbox, {})
            self.assertEqual(signer.swaps["trade"]["bid_event"]["id"], "cd" * 32)
            self.assertIn("stays here", signer.swaps["trade"]["detail"])

    def test_a_placeholder_view_key_is_not_sent(self):
        import hashlib

        with tempfile.TemporaryDirectory() as directory:
            state = LightState(
                self._config(True),
                sender=lambda url, frame: None,
                store_path=os.path.join(directory, "users"),
            )
            signer = Signer()
            self._open(state, signer)
            slot = "3a20" + ("a5" * 32)
            signer.swaps["trade"]["bid_plain"] = slot
            self.assertFalse(state.note_sealed(signer, "trade", _event()))
            self.assertEqual(signer.outbox, {})
            self.assertIn("placeholder", signer.swaps["trade"]["detail"])
            same = hashlib.sha256(bytes.fromhex(slot)).hexdigest()
            self.assertFalse(state.note_sealed(signer, "trade", _event(), same))
            other = hashlib.sha256(bytes.fromhex("3a20" + ("11" * 32))).hexdigest()
            self.assertTrue(state.note_sealed(signer, "trade", _event(), other))
            self.assertEqual(signer.outbox["trade"][0]["id"], "cd" * 32)

    def test_send_on_sends_the_reply_before_our_payment_and_then_the_claim(self):
        seen = []

        def network(action, coin, payload):
            seen.append((action, coin))
            if action == "watch":
                return {"found": True, "confirmations": 1}
            return "ab" * 32

        with tempfile.TemporaryDirectory() as directory:
            state = LightState(
                self._config(True),
                sender=lambda url, frame: seen.append(("relay", url)),
                network=network,
                store_path=os.path.join(directory, "users"),
            )
            signer = Signer()
            self._open(state, signer)
            self.assertTrue(state.note_sealed(signer, "trade", _event()))
            state.flush_outbox("aa" * 32)
            self.assertIn("cd" * 32, signer.sent["trade"])
            signer.swaps["trade"]["their_lock_ok"] = True
            signer.swaps["trade"]["our_lock_hold"] = True
            signer.swaps["trade"]["signed_tx"] = "0200000001"
            signer.swaps["trade"]["their_lock_confs"] = 1
            state.walk_once()
            self.assertTrue(signer.swaps["trade"]["our_lock_hold"])
            self.assertNotIn(("broadcast", "btc"), seen)
            signer.swaps["trade"]["reply_plain"] = "08aa"
            reply = _event(id="12" * 32)
            self.assertTrue(state.note_sealed(signer, "trade", reply))
            state.flush_outbox("aa" * 32)
            self.assertIn("12" * 32, signer.sent["trade"])
            state.walk_once()
            self.assertFalse(signer.swaps["trade"]["our_lock_hold"])
            self.assertIn(("broadcast", "btc"), seen)
            signer.swaps["trade"]["claim_tx"] = "02000000bb"
            state.walk_once()
            self.assertTrue(signer.swaps["trade"]["claim_sent"])
            self.assertEqual(signer.swaps["trade"]["state"], "complete")
            self.assertIn(("broadcast", "xbt"), seen)


class SessionTests(unittest.TestCase):
    def _config(self):
        return load_config(
            {
                "listen": "127.0.0.1:9",
                "coins": {"btc": {"backend": "electrum", "electrum": ["electrum.example:50002"]}},
            }
        )

    def test_a_restart_opens_the_same_channel(self):
        with tempfile.TemporaryDirectory() as directory:
            sessions = os.path.join(directory, "light-sessions.json")
            users = os.path.join(directory, "users")
            config = self._config()
            state = LightState(config, store_path=users, session_path=sessions)
            client = Channel()
            approval = Ed25519PrivateKey.generate()
            public = approval.public_key().public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw
            )
            signer = Signer()
            signer.channel.pair(client.public, public)
            signer_id = "ab" * 8
            with state._lock:
                state.bind(client.public.hex(), signer)
                signer.challenge = "cd" * 32
                signer.approval = "manual"
                state.signers[signer_id] = signer
                state.persist(signer)
                state.save_sessions()
            secret = signer.channel.private_bytes().hex()
            user_file = os.path.join(users, client.public.hex() + ".json")
            with open(user_file, encoding="utf-8") as handle:
                self.assertNotIn(secret, handle.read())
            self.assertEqual(os.stat(sessions).st_mode & 0o777, 0o600)
            client.pair(signer.channel.public, public)
            blob = client.seal({"op": "status"})

            restarted = LightState(config, store_path=users, session_path=sessions)
            again = restarted.signers[signer_id]
            self.assertEqual(again.channel.public, signer.channel.public)
            self.assertEqual(again.channel.open(blob), {"op": "status"})
            self.assertEqual(again.approval, "manual")
            self.assertEqual(again.challenge, "cd" * 32)
            with restarted._lock:
                restarted.disconnect(again)
            gone = LightState(config, store_path=users, session_path=sessions)
            self.assertNotIn(signer_id, gone.signers)

            broken = os.path.join(directory, "broken.json")
            with open(broken, "w", encoding="utf-8") as handle:
                handle.write("{")
            bad = LightState(config, session_path=broken)
            self.assertFalse(bad.sessions_writable)
            self.assertEqual(bad.signers, {})
            with bad._lock:
                bad.save_sessions()
            with open(broken, encoding="utf-8") as handle:
                self.assertEqual(handle.read(), "{")

    def test_a_sent_claim_is_not_a_mempool_wait(self):
        from basicswap.light.swaps import apply_watch

        def network(*_args):
            raise AssertionError("a finished claim is not watched")

        state = LightState(self._config(), network=network)
        signer = Signer()
        with state._lock:
            state.bind("aa" * 32, signer)
            signer.swaps["trade-1"] = {
                "id": "trade-1",
                "state": "watching",
                "claim_sent": True,
                "broadcast": True,
                "txid": "ab" * 32,
                "confirmations": 0,
                "detail": "The lock is in the mempool. The server is watching it.",
            }
        state.walk_once()
        swap = signer.swaps["trade-1"]
        self.assertEqual(swap["state"], "complete")
        self.assertEqual(swap["detail"], "The claim is on the network.")
        state.walk_once()
        self.assertEqual(swap["detail"], "The claim is on the network.")

        refused = {
            "state": "watching",
            "claim_sent": True,
            "claim_sent_error": "no",
            "detail": "The network refused it. It is saved and was not accepted.",
            "confirmations": 0,
        }
        self.assertTrue(apply_watch(refused, {"found": True, "confirmations": 2}))
        self.assertEqual(refused["state"], "watching")
        self.assertIn("refused", refused["detail"])
        self.assertEqual(refused["confirmations"], 2)


if __name__ == "__main__":
    unittest.main()
