#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

"""One follower swap across the split. A test key signs in the extension.
His coin class checks the result. Nothing is published.
"""

import json
import os
import struct
import subprocess
import sys
import unittest

from basicswap.light.bidmsg import bid_payload, sigs_payload
from basicswap.light.chain import add_witness, txid_of, witness_item
from basicswap.light.connor import (
    check_accept,
    check_claim,
    contract_sighash,
    sum_pubkeys,
    verify_adaptor_tx,
    verify_refund_sig,
)
from basicswap.light.locktx import build_lock, build_payment, p2wpkh, p2wsh, refund_script
from basicswap.light.pubkey import verify_adaptor, verify_key_proof

_NODE = "/mnt/Apps/ops/docker-pool/data/overlay2/d2c352bc9139be7e0a1ada5adcd7456fc5edcf25b9615169ff4a249aca093606/diff/usr/bin/node"
_EXT = "/mnt/Apps/src/basicswap-light/extension"
_HIS = "/mnt/Apps/src/pydeps:/mnt/Apps/src/basicswap"
# Fixed test scalars. They are not a wallet.
_LEADER_LOCK = "22" * 32
_FOLLOWER_RECEIVE = "11" * 32
_LEADER_SPEND = "33" * 32
_FOLLOWER_PAY = "44" * 32
_MESSAGE_FROM = "55" * 32
_MESSAGE_TO = "66" * 32
_VIEW = "77" * 32
_OFFER = "ab" * 28


def _node(request):
    if not os.path.isfile(_NODE):
        raise unittest.SkipTest("node is not available for the extension signer")
    done = subprocess.run(
        [_NODE, os.path.join(_EXT, "scripted_sign.mjs")],
        input=json.dumps(request),
        text=True,
        capture_output=True,
        cwd=_EXT,
        timeout=30,
        check=False,
    )
    if done.returncode != 0:
        raise AssertionError(done.stderr[-400:] or "the extension signer failed")
    return json.loads(done.stdout)


def _his(code):
    env = dict(os.environ)
    env["PYTHONPATH"] = _HIS
    env["PYTHONNOUSERSITE"] = "1"
    done = subprocess.run(
        [sys.executable, "-c", code],
        text=True,
        capture_output=True,
        env=env,
        cwd="/mnt/Apps/src/pydeps",
        timeout=30,
        check=False,
    )
    if done.returncode != 0:
        raise AssertionError(done.stderr[-400:] or "his code did not run")
    return done.stdout.strip().splitlines()


class ScriptedPassTests(unittest.TestCase):
    def test_one_swap_crosses_the_split(self):
        pubs = _node({
            "op": "pubs",
            "keys": {
                "leader_lock": _LEADER_LOCK,
                "follower_receive": _FOLLOWER_RECEIVE,
                "leader_spend": _LEADER_SPEND,
                "follower_pay": _FOLLOWER_PAY,
                "message_to": _MESSAGE_TO,
            },
        })
        kal = bytes.fromhex(pubs["leader_lock"])
        kaf = bytes.fromhex(pubs["follower_receive"])
        leader_spend = bytes.fromhex(pubs["leader_spend"])
        follower_pay = bytes.fromhex(pubs["follower_pay"])
        offer_id = bytes.fromhex(_OFFER)

        proof = _node({"op": "proof", "secret": _FOLLOWER_PAY, "offer": _OFFER})
        self.assertEqual(proof["pub"], follower_pay.hex())
        proof_bytes = bytes.fromhex(proof["proof"])
        self.assertTrue(verify_key_proof(follower_pay + proof_bytes, "proof kbsf owned for swap", offer_id))
        inline = (
            "from coincurve.keys import PublicKey\n"
            "import hashlib\n"
            f"proof=bytes.fromhex({(follower_pay + proof_bytes).hex()!r})\n"
            f"offer=bytes.fromhex({_OFFER!r})\n"
            "digest=hashlib.sha256(b'proof kbsf owned for swap'+proof[:33]+offer).digest()\n"
            "r=int.from_bytes(proof[33:65],'big'); s=int.from_bytes(proof[65:],'big')\n"
            "def enc(n):\n"
            " b=n.to_bytes((max(n.bit_length(),1)+7)//8,'big')\n"
            " b=(b'\\x00'+b) if b[0]&0x80 else b\n"
            " return b'\\x02'+bytes((len(b),))+b\n"
            "body=enc(r)+enc(s)\n"
            "der=bytes((0x30,len(body)))+body\n"
            "print('yes' if PublicKey(proof[:33]).verify(der, digest, hasher=None) else 'no')\n"
        )
        self.assertEqual(_his(inline), ["yes"])

        plain = bid_payload(offer_id, 100000, 50000, kaf, follower_pay, proof_bytes, p2wpkh(kaf)[2:], "nostr")
        marker = "3a20" + ("a5" * 32)
        low = plain.hex().lower()
        self.assertEqual(low.count(marker), 1)
        at = low.index(marker)
        spliced = bytes.fromhex(low[:at] + "3a20" + _VIEW + low[at + len(marker):])
        sealed = _node({
            "op": "seal",
            "sender": _MESSAGE_FROM,
            "their": pubs["message_to"],
            "payload": spliced.hex(),
            "timestamp": 1700000000,
        })
        opened = _his(
            "from basicswap.util.smsg import smsgDecrypt\n"
            f"raw=bytes.fromhex({sealed['raw']!r})\n"
            f"key=bytes.fromhex({_MESSAGE_TO!r})\n"
            "msg=smsgDecrypt(key, raw, output_dict=True)\n"
            "print(msg['hex'])\n"
            "print(msg['pubkey_from'])\n"
            "print(msg['msgid'])\n"
        )
        self.assertEqual(opened[0], spliced.hex())
        self.assertEqual(len(opened[2]), 56)
        from basicswap.messages_npb import XmrBidMessage
        if "/mnt/Apps/src/basicswap" not in sys.path:
            sys.path.append("/mnt/Apps/src/basicswap")
        parsed = XmrBidMessage(init_all=False)
        parsed.from_bytes(bytes.fromhex(opened[0])[1:])
        self.assertEqual(parsed.kbvf, bytes.fromhex(_VIEW))
        self.assertEqual(parsed.pkaf, kaf)
        self.assertEqual(parsed.kbsf_dleag, follower_pay + proof_bytes)
        self.assertEqual(parsed.offer_msg_id, offer_id)
        self.assertEqual(parsed.amount, 100000)
        self.assertEqual(parsed.amount_to, 50000)
        self.assertEqual(parsed.dest_af, p2wpkh(kaf)[2:])
        self.assertEqual(parsed.message_nets, "nostr")

        utxo = {"txid": "cd" * 32, "vout": 1, "value": 100000, "height": 10}
        change = bytes.fromhex("0014" + "33" * 20)
        built = build_lock([utxo], 50000, kal, kaf, change, False)
        lock_script = bytes.fromhex(built["lock_script"])
        refund_code = refund_script(kal, kaf, 4194361)
        refund_dest = p2wsh(refund_code)
        version = struct.pack("<i", 2)
        refund_in = bytes.fromhex(txid_of(built["raw"]))[::-1] + struct.pack("<I", 0) + b"\x00" + struct.pack("<I", 4194361)
        refund = version + b"\x01" + refund_in + b"\x01" + struct.pack("<q", 50000 - 152) + bytes((len(refund_dest),)) + refund_dest + b"\x00" * 4
        spend_dest = bytes.fromhex("0014" + "44" * 20)
        spend_in = bytes.fromhex(txid_of(refund.hex()))[::-1] + struct.pack("<I", 0) + b"\x00" + struct.pack("<I", 1)
        refund_spend = version + b"\x01" + spend_in + b"\x01" + struct.pack("<q", (50000 - 152) - 152) + bytes((len(spend_dest),)) + spend_dest + b"\x00" * 4
        refund_hash, refund_type = contract_sighash("xbt", refund, lock_script, 50000)
        leader_sig = _node({
            "op": "sign",
            "secret": _LEADER_LOCK,
            "sighash": refund_hash.hex(),
            "type": refund_type,
        })["sig"]
        check_accept(
            "xbt", built["raw"], lock_script, refund, refund_code, refund_spend,
            kal, kaf, bytes.fromhex(leader_sig), 50000, 1010, 4194361, 4194361,
        )
        follower_sig = _node({
            "op": "sign",
            "secret": _FOLLOWER_RECEIVE,
            "sighash": refund_hash.hex(),
            "type": refund_type,
        })["sig"]
        self.assertTrue(verify_refund_sig("xbt", refund, lock_script, bytes.fromhex(follower_sig), kaf, 50000))

        spend_value = (50000 - 152)
        spend_hash, _spend_type = contract_sighash("xbt", refund_spend, refund_code, spend_value)
        adaptor = _node({
            "op": "adaptor",
            "secret": _FOLLOWER_RECEIVE,
            "encrypt": leader_spend.hex(),
            "msg": spend_hash.hex(),
        })["ct"]
        self.assertEqual(len(adaptor), 392)
        self.assertTrue(verify_adaptor(kaf, leader_spend, spend_hash, bytes.fromhex(adaptor)))
        self.assertTrue(verify_adaptor_tx(
            "xbt", refund_spend, refund_code, bytes.fromhex(adaptor), kaf, leader_spend, spend_value,
        ))
        reply = sigs_payload(bytes.fromhex(opened[2]), bytes.fromhex(adaptor), bytes.fromhex(follower_sig))
        self.assertEqual(reply[0], 8)

        shared = sum_pubkeys("xbt", follower_pay, leader_spend)
        dest = p2wpkh(shared)
        his_dest = _his(
            "from basicswap.interface.xbt.xbt import XBTInterface\n"
            "class L:\n"
            " def info(self,*a,**k): pass\n"
            " def warning(self,*a,**k): pass\n"
            " def info_s(self,*a,**k): pass\n"
            " def debug(self,*a,**k): pass\n"
            " def id(self,v):\n"
            "  return v.hex() if isinstance(v,(bytes,bytearray)) else str(v)\n"
            "class C:\n"
            " log=L(); settings={}\n"
            " def getChainClientSettings(self, coin): return {}\n"
            " def getBaseAltruistic(self): return False\n"
            "ci=XBTInterface({'rpcport':9,'rpcauth':'none','blocks_confirmed':1,'conf_target':2,'use_segwit':True,'connection_type':'rpc'},'mainnet',swap_client=C())\n"
            f"pub=bytes.fromhex({shared.hex()!r})\n"
            "print(ci.getPkDest(pub).hex())\n"
            "print(ci.pubkey_to_segwit_address(pub))\n"
        )
        self.assertEqual(his_dest[0], dest.hex())
        paid = build_payment([utxo], 50000, dest, change, True)
        raw_paid = bytes.fromhex(paid["raw"])
        needle = bytes((len(dest),)) + dest
        at_out = raw_paid.find(needle)
        self.assertGreater(at_out, 8)
        self.assertEqual(int.from_bytes(raw_paid[at_out - 8:at_out], "little"), 50000)

        pay_us = p2wpkh(kaf)
        claim_in = bytes.fromhex(txid_of(built["raw"]))[::-1] + struct.pack("<I", 0) + b"\x00" + struct.pack("<I", 0)
        claim = version + b"\x01" + claim_in + b"\x01" + struct.pack("<q", 50000 - 164) + bytes((len(pay_us),)) + pay_us + b"\x00" * 4
        check_claim("xbt", claim, built["raw"], lock_script, pay_us[2:], 1010, refund)
        claim_hash, claim_type = contract_sighash("xbt", claim, lock_script, 50000)
        release = _node({
            "op": "adaptor",
            "secret": _LEADER_LOCK,
            "encrypt": follower_pay.hex(),
            "msg": claim_hash.hex(),
        })["ct"]
        opened_leader = _node({"op": "open", "secret": _FOLLOWER_PAY, "ct": release})["der"]
        our_claim = _node({
            "op": "sign",
            "secret": _FOLLOWER_RECEIVE,
            "sighash": claim_hash.hex(),
            "type": claim_type,
        })["sig"]
        self.assertTrue(verify_refund_sig(
            "xbt", claim, lock_script, bytes.fromhex(opened_leader + f"{claim_type:02x}"), kal, 50000,
        ))
        self.assertTrue(verify_refund_sig("xbt", claim, lock_script, bytes.fromhex(our_claim), kaf, 50000))
        leader_claim = opened_leader + f"{claim_type:02x}"
        witness = add_witness(claim.hex(), [b"", bytes.fromhex(leader_claim), bytes.fromhex(our_claim), lock_script])
        self.assertEqual(witness_item(witness, 0), b"")
        self.assertEqual(witness_item(witness, 1), bytes.fromhex(leader_claim))
        self.assertEqual(witness_item(witness, 2), bytes.fromhex(our_claim))
        self.assertEqual(witness_item(witness, 3), lock_script)

        # Failure: they publish the signature that opens our adaptor. That reveals
        # their spend key, and our pay key plus that key spends our coins home.
        from basicswap.light.locktx import build_shared_spend
        opened_refund = _node({"op": "open", "secret": _LEADER_SPEND, "ct": adaptor})["der"]
        home = bytes.fromhex("0014" + "55" * 20)
        back = build_shared_spend(txid_of(paid["raw"]), 0, 50000, shared, home, False)
        script_code = b"\x76\xa9\x14" + dest[2:] + b"\x88\xac"
        returned = _node({
            "op": "shared",
            "encrypt_pub": leader_spend.hex(),
            "ct": adaptor,
            "opened": opened_refund,
            "local": _FOLLOWER_PAY,
            "sighash": back["sighash"],
            "type": back["type"],
        })
        self.assertEqual(bytes.fromhex(returned["pub"]), shared)
        self.assertTrue(verify_refund_sig(
            "btc", bytes.fromhex(back["raw"]), script_code, bytes.fromhex(returned["sig"]), shared, 50000,
        ))
        from basicswap.light.server import _remember_refund_spend
        prepared = {
            "shared_pub": shared.hex(),
            "our_lock_raw": paid["raw"],
            "spk": home.hex(),
            "pay_sats": 50000,
            "pay_coin": "btc",
        }
        _remember_refund_spend(prepared)
        self.assertTrue(prepared.get("refund_spend_raw"))
        self.assertFalse(prepared.get("refund_error"))
        armed = _node({
            "op": "shared",
            "encrypt_pub": leader_spend.hex(),
            "ct": adaptor,
            "opened": opened_refund,
            "local": _FOLLOWER_PAY,
            "sighash": prepared["refund_sighash"],
            "type": prepared["refund_sighash_type"],
        })
        self.assertTrue(verify_refund_sig(
            "btc",
            bytes.fromhex(prepared["refund_spend_raw"]),
            script_code,
            bytes.fromhex(armed["sig"]),
            shared,
            50000,
        ))


if __name__ == "__main__":
    unittest.main()
