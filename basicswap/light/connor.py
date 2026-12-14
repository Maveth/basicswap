# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

"""Ask Connor's coin class for the contract sighash.

This package is also named basicswap, so his interface is run in a
separate process. The extension still holds the keys.
"""

import json
import os
import subprocess
import sys

from .coins import interface_name
from .config import LightConfigError

_HELPER = "/mnt/Apps/src/pydeps/connor_sighash.py"
_PATH = "/mnt/Apps/src/pydeps:/mnt/Apps/src/basicswap"


def _call(payload):
    env = dict(os.environ)
    env["PYTHONPATH"] = _PATH
    env["PYTHONNOUSERSITE"] = "1"
    try:
        done = subprocess.run(
            [sys.executable, _HELPER],
            input=json.dumps(payload),
            text=True,
            capture_output=True,
            env=env,
            timeout=20,
            cwd="/mnt/Apps/src/pydeps",
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise LightConfigError("Connor's coin code did not run") from exc
    if done.returncode != 0 or not done.stdout:
        raise LightConfigError("Connor's coin code did not run")
    try:
        return json.loads(done.stdout)
    except json.JSONDecodeError as exc:
        raise LightConfigError("Connor's coin code did not run") from exc


def usdc_contract():
    """His Arc contract address. No bid is sent."""
    answer = _call({"op": "usdc_contract"})
    try:
        return str(answer["address"]), int(answer["chain_id"])
    except (KeyError, TypeError, ValueError) as exc:
        raise LightConfigError("Connor's Arc contract did not run") from exc


def usdc_sign_proof(key, offer_id):
    """His signKeyProof for a USDC bid's secp leg. Tests only. The signer signs its own key."""
    answer = _call({
        "op": "usdc_sign_proof",
        "key": _hex(key),
        "offer_id": _hex(offer_id),
    })
    try:
        return bytes.fromhex(answer["proof"])
    except (KeyError, TypeError, ValueError) as exc:
        raise LightConfigError("Connor's key proof did not run") from exc


def usdc_bid(offer_id, amount, amount_to, time_valid, claimer, view_key, proof, gas_request=0):
    """His EvmXmrBidMessage for a USDC bid, checked by his verifyKeyProof."""
    answer = _call({
        "op": "usdc_bid",
        "offer_id": _hex(offer_id),
        "amount": int(amount),
        "amount_to": int(amount_to),
        "time_valid": int(time_valid),
        "claimer": str(claimer),
        "kbv": _hex(view_key),
        "proof": _hex(proof),
        "gas_request": int(gas_request),
    })
    try:
        return {
            "payload": bytes.fromhex(answer["payload"]),
            "type": int(answer["type"]),
            "pubkey": bytes.fromhex(answer["pubkey"]),
            "contract": str(answer["contract"]),
            "amount": int(answer["amount"]),
            "amount_to": int(answer["amount_to"]),
            "claimer": str(answer["claimer"]),
        }
    except (KeyError, TypeError, ValueError) as exc:
        raise LightConfigError("Connor's USDC bid did not run") from exc


def contract_sighash(ticker, raw, script, value):
    """Digest and sighash type from his BTC or XBT class."""
    if isinstance(raw, bytes):
        raw = raw.hex()
    if isinstance(script, bytes):
        script = script.hex()
    coin = interface_name(ticker)
    if not coin:
        raise LightConfigError(f"{ticker} does not use this script path")
    answer = _call({
        "op": "sighash",
        "coin": coin,
        "raw": raw,
        "script": script,
        "value": int(value),
    })
    try:
        return bytes.fromhex(answer["digest"]), int(answer["type"])
    except (KeyError, TypeError, ValueError) as exc:
        raise LightConfigError("Connor's sighash did not run") from exc


def wallet_sighashes(ticker, raw, script, utxos):
    """One digest per input from his wallet sighash. The key stays in the extension."""
    if isinstance(raw, bytes):
        raw = raw.hex()
    if isinstance(script, bytes):
        script = script.hex()
    coin = interface_name(ticker)
    if not coin:
        raise LightConfigError(f"{ticker} does not use this script path")
    rows = []
    for item in utxos:
        row = {"value": int(item["value"])}
        if item.get("address"):
            row["address"] = item["address"]
        if item.get("pubkey"):
            pubkey = item["pubkey"]
            row["pubkey"] = pubkey.hex() if isinstance(pubkey, bytes) else pubkey
        if item.get("txid"):
            row["txid"] = item["txid"]
        row["vout"] = int(item.get("vout") or 0)
        rows.append(row)
    answer = _call({"op": "wallet", "coin": coin, "raw": raw, "script": script, "utxos": rows})
    try:
        return [bytes.fromhex(item) for item in answer["digests"]], int(answer["type"])
    except (KeyError, TypeError, ValueError) as exc:
        raise LightConfigError("Connor's wallet sighash did not run") from exc


def payment_fee(ticker, raw, fee_rate):
    """His fee for a native segwit payment at the offer's coin-B rate."""
    coin = interface_name(ticker)
    if not coin:
        raise LightConfigError(f"{ticker} does not use this script path")
    if isinstance(raw, bytes):
        raw = raw.hex()
    answer = _call({
        "op": "fee",
        "coin": coin,
        "raw": raw,
        "fee_rate": int(fee_rate),
    })
    try:
        return int(answer["fee"])
    except (KeyError, TypeError, ValueError) as exc:
        raise LightConfigError("Connor's fee did not run") from exc


def verify_refund_sig(ticker, raw, script, signature, pubkey, value):
    """His verifyTxSig on the refund of their lock."""
    coin = interface_name(ticker)
    if not coin:
        raise LightConfigError(f"{ticker} does not use this script path")
    answer = _call({
        "op": "verify_sig",
        "coin": coin,
        "raw": _hex(raw),
        "script": _hex(script),
        "sig": _hex(signature),
        "pubkey": _hex(pubkey),
        "value": int(value),
    })
    return bool(answer.get("ok"))


def verify_adaptor_tx(ticker, raw, script, ciphertext, sign_pub, encrypt_pub, value):
    """His verifyTxOtVES. The hash is his sighash of this transaction."""
    coin = interface_name(ticker)
    if not coin:
        raise LightConfigError(f"{ticker} does not use this script path")
    answer = _call({
        "op": "verify_adaptor",
        "coin": coin,
        "raw": _hex(raw),
        "script": _hex(script),
        "ct": _hex(ciphertext),
        "sign_pub": _hex(sign_pub),
        "encrypt_pub": _hex(encrypt_pub),
        "value": int(value),
    })
    return bool(answer.get("ok"))


def check_claim(ticker, spend_tx, lock_tx, lock_script, pkh, fee_rate, refund_tx=""):
    """His check of the spend that pays us. Returns nothing when the spend is refused."""
    coin = interface_name(ticker)
    if not coin:
        raise LightConfigError(f"{ticker} does not use this script path")
    answer = _call({
        "op": "claim",
        "coin": coin,
        "spend_tx": _hex(spend_tx),
        "lock_tx": _hex(lock_tx),
        "lock_script": _hex(lock_script),
        "pkh": _hex(pkh),
        "fee_rate": int(fee_rate),
        "refund_tx": _hex(refund_tx) if refund_tx else "",
    })
    if not answer.get("ok"):
        raise LightConfigError(str(answer.get("error") or "Their spend was refused."))


def sum_pubkeys(ticker, left, right):
    """His sum of the two spend pubkeys. No private key is used."""
    coin = interface_name(ticker) or "btc"
    answer = _call({
        "op": "sum",
        "coin": coin,
        "left": _hex(left),
        "right": _hex(right),
    })
    try:
        return bytes.fromhex(answer["pub"])
    except (KeyError, TypeError, ValueError) as exc:
        raise LightConfigError("Connor's pubkey sum did not run") from exc


def _hex(value):
    if isinstance(value, bytes):
        return value.hex()
    return value


def check_accept(ticker, lock_tx, lock_script, refund_tx, refund_script, spend_tx, kal, kaf, leader_sig, amount, fee_rate, sequence, csv):
    """His lock, refund, and refund-spend checks. Returns the lock output index."""
    coin = interface_name(ticker)
    if not coin:
        raise LightConfigError(f"{ticker} does not use this script path")
    answer = _call({
        "op": "check",
        "coin": coin,
        "lock_tx": _hex(lock_tx),
        "lock_script": _hex(lock_script),
        "refund_tx": _hex(refund_tx),
        "refund_script": _hex(refund_script),
        "spend_tx": _hex(spend_tx),
        "kal": _hex(kal),
        "kaf": _hex(kaf),
        "leader_sig": _hex(leader_sig),
        "amount": int(amount),
        "fee_rate": int(fee_rate),
        "sequence": int(sequence),
        "csv": int(csv),
    })
    if not answer.get("ok"):
        raise LightConfigError(str(answer.get("error") or "Their lock was refused."))
    return int(answer["vout"])
