# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

"""Unsigned lock transactions. The signer holds the keys and signs the inputs.

Coin A, the coins we receive, uses a 2-of-2 witness script. Coin B, the coins
we pay, is a payment to the shared pubkey. Nothing here is broadcast.
"""

import hashlib
import struct

from .chain import txid_of
from .config import LightConfigError
from .pubkey import verify_sig
from .sighash import bip143, first_outpoint, first_script, output_at, output_count, output_paying, unified

SIGHASH_ALL = 0x01
SIGHASH_UNIFIED = 0x21
_FEE = 2000
_DUST = 546


def _sha256(data):
    return hashlib.sha256(data).digest()


def _dsha256(data):
    return _sha256(_sha256(data))


def _ser_string(data):
    n = len(data)
    if n < 0xFD:
        return bytes((n,)) + data
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n) + data
    raise LightConfigError("script is too long")


def _outpoint(txid, vout):
    return bytes.fromhex(txid)[::-1] + struct.pack("<I", vout)


def script_2of2(pk_a, pk_b):
    if len(pk_a) != 33 or len(pk_b) != 33:
        raise LightConfigError("lock keys must be compressed pubkeys")
    return b"\x52\x21" + pk_a + b"\x21" + pk_b + b"\x52\xae"


def p2wsh(script):
    return b"\x00\x20" + _sha256(script)


def p2wpkh(pubkey):
    if len(pubkey) != 33:
        raise LightConfigError("a payment key must be a compressed pubkey")
    digest = hashlib.new("ripemd160", _sha256(pubkey)).digest()
    return b"\x00\x14" + digest


def _outputs(lock_value, lock_spk, change_value, change_spk):
    outs = [(lock_value, lock_spk)]
    if change_value >= _DUST:
        outs.append((change_value, change_spk))
    return outs


def _hash_outs(outs):
    raw = b"".join(struct.pack("<q", value) + _ser_string(spk) for value, spk in outs)
    return _sha256(raw)


def build_lock(utxos, pay_sats, pk_ours, pk_theirs, change_spk, unified):
    """Unsigned 2-of-2 for the coins the maker locks. Nothing is broadcast."""
    script = script_2of2(pk_ours, pk_theirs)
    return _build(utxos, pay_sats, p2wsh(script), change_spk, unified, script)


def build_payment(utxos, pay_sats, dest_spk, change_spk, unified, fee=None):
    """Unsigned payment to the shared key. The wallet signs the inputs only."""
    if len(dest_spk) != 22 or dest_spk[:2] != b"\x00\x14":
        raise LightConfigError("the shared payment must be a native segwit output")
    return _build(utxos, pay_sats, dest_spk, change_spk, unified, b"", _FEE if fee is None else int(fee))


def _build(utxos, pay_sats, dest_spk, change_spk, unified, script, fee=_FEE):
    """Pick confirmed coins and build one unsigned transaction. Nothing is broadcast."""
    confirmed = [u for u in utxos if int(u.get("height") or 0) > 0]
    chosen = []
    total = 0
    for utxo in sorted(confirmed, key=lambda item: int(item["value"])):
        chosen.append(utxo)
        total += int(utxo["value"])
        if total >= pay_sats + fee + _DUST:
            break
    if total < pay_sats + fee:
        raise LightConfigError("not enough confirmed coins for the lock and the fee")
    change = total - pay_sats - fee
    if change < _DUST:
        change = 0
    outs = _outputs(pay_sats, dest_spk, change, change_spk)
    version = struct.pack("<i", 2)
    locktime = struct.pack("<I", 0)
    prevouts = b"".join(_outpoint(u["txid"], int(u["vout"])) for u in chosen)
    sequences = b"".join(struct.pack("<I", 0xFFFFFFFD) for _ in chosen)
    outputs = b"".join(struct.pack("<q", value) + _ser_string(spk) for value, spk in outs)
    vin = b"".join(
        _outpoint(u["txid"], int(u["vout"])) + b"\x00" + struct.pack("<I", 0xFFFFFFFD)
        for u in chosen
    )
    raw = version + bytes((len(chosen),)) + vin + bytes((len(outs),)) + outputs + locktime
    sighashes = []
    for index, utxo in enumerate(chosen):
        script_code = b"\x76\xa9\x14" + change_spk[2:] + b"\x88\xac"
        spent = b"\x00\x14" + change_spk[2:]
        if unified:
            tag = _sha256(b"UnifiedSighash")
            digest = _sha256(b"".join((
                tag,
                tag,
                bytes((0, SIGHASH_UNIFIED)),
                struct.pack("<iIB", 2, 0, 0),
                _sha256(prevouts),
                _sha256(b"".join(struct.pack("<q", int(u["value"])) for u in chosen)),
                _sha256(b"".join(_ser_string(spent) for _ in chosen)),
                _sha256(sequences),
                _sha256(outputs),
                struct.pack("<BI", 1, index),
                _ser_string(script_code),
            )))
            sighash_type = SIGHASH_UNIFIED
        else:
            digest = _dsha256(b"".join((
                version,
                _sha256(prevouts),
                _sha256(sequences),
                _outpoint(utxo["txid"], int(utxo["vout"])),
                _ser_string(script_code),
                struct.pack("<q", int(utxo["value"])),
                struct.pack("<I", 0xFFFFFFFD),
                _hash_outs(outs),
                locktime,
                struct.pack("<I", SIGHASH_ALL),
            )))
            sighash_type = SIGHASH_ALL
        sighashes.append({
            "index": index,
            "txid": utxo["txid"],
            "vout": int(utxo["vout"]),
            "value": int(utxo["value"]),
            "sighash": digest.hex(),
            "type": sighash_type,
        })
    return {
        "raw": raw.hex(),
        "lock_script": script.hex(),
        "fee": total - pay_sats - change,
        "change": change,
        "sighashes": sighashes,
    }


def _script_num(value):
    number = int(value)
    if number < 1 or number > 0xFFFFFFFF:
        raise LightConfigError("their refund delay is wrong")
    if number <= 16:
        return bytes((0x50 + number,))
    raw = number.to_bytes((number.bit_length() + 7) // 8, "little")
    if raw[-1] & 0x80:
        raw += b"\x00"
    if len(raw) > 4:
        raise LightConfigError("their refund delay is wrong")
    return bytes((len(raw),)) + raw


def refund_script(pkal, pkaf, csv_val):
    """The lock-refund witness script. IF is the 2-of-2, ELSE is our key after the delay."""
    if len(pkal) != 33 or len(pkaf) != 33:
        raise LightConfigError("their refund script is not the lock refund")
    return b"".join((
        b"\x63\x51\xb2\x75\x52\x21",
        pkal,
        b"\x21",
        pkaf,
        b"\x52\xae\x67",
        _script_num(csv_val),
        b"\xb2\x75\x21",
        pkaf,
        b"\xac\x68",
    ))


def check_refund_script(script, pkal, pkaf):
    """Refuse a refund script that is not Connor's lock-refund script for these keys."""
    prefix = b"\x63\x51\xb2\x75\x52\x21" + pkal + b"\x21" + pkaf + b"\x52\xae\x67"
    if not script.startswith(prefix):
        raise LightConfigError("their refund script is not the lock refund")
    rest = script[len(prefix):]
    if not rest:
        raise LightConfigError("their refund script is not the lock refund")
    marker = rest[0]
    if 0x51 <= marker <= 0x60:
        csv_val, used = marker - 0x50, 1
    elif 1 <= marker <= 4 and len(rest) > marker:
        body = rest[1:1 + marker]
        csv_val, used = int.from_bytes(body, "little"), 1 + marker
        if body[-1] & 0x80:
            raise LightConfigError("their refund delay is wrong")
    else:
        raise LightConfigError("their refund script is not the lock refund")
    if rest[used:] != b"\xb2\x75\x21" + pkaf + b"\xac\x68":
        raise LightConfigError("their refund script is not the lock refund")
    if script != refund_script(pkal, pkaf, csv_val):
        raise LightConfigError("their refund script is not the lock refund")
    return csv_val


def check_refund_output(refund_raw, refund_script_bytes, pkal, pkaf, amount):
    """Their refund output must pay the refund script, and the fee must be positive."""
    csv_val = check_refund_script(refund_script_bytes, pkal, pkaf)
    raw = refund_raw if isinstance(refund_raw, bytes) else bytes.fromhex(refund_raw)
    if output_count(raw) != 1:
        raise LightConfigError("their refund does not have one output")
    paid = output_paying(raw, p2wsh(refund_script_bytes))
    if paid is None or paid[1] <= 0 or paid[1] >= int(amount):
        raise LightConfigError("their refund fee is wrong")
    return csv_val


def check_refund_spend_tx(spend_raw, refund_raw):
    """The adaptor spend must spend their refund and pay a positive fee."""
    spend = spend_raw if isinstance(spend_raw, bytes) else bytes.fromhex(spend_raw)
    refund = refund_raw if isinstance(refund_raw, bytes) else bytes.fromhex(refund_raw)
    if first_script(spend) != b"":
        raise LightConfigError("their input script is not empty")
    spent, vout, count, locktime, version, sequence = first_outpoint(spend)
    if (
        count != 1
        or output_count(spend) != 1
        or vout != 0
        or sequence != 1
        or version != struct.pack("<i", 2)
        or locktime != b"\x00\x00\x00\x00"
        or spent != txid_of(refund.hex())
    ):
        raise LightConfigError("their refund spend does not spend their refund")
    refund_value = output_at(refund, 0)[0]
    spend_value = output_at(spend, 0)[0]
    if spend_value <= 0 or spend_value >= refund_value:
        raise LightConfigError("their refund spend fee is wrong")


def check_claim_spend(spend_raw, lock_txid, lock_vout, dest_spk, amount):
    """Their spend must use their lock and pay our address, minus a small fee."""
    raw = spend_raw if isinstance(spend_raw, bytes) else bytes.fromhex(spend_raw)
    if first_script(raw) != b"":
        raise LightConfigError("their input script is not empty")
    spent, vout, count, locktime, version, sequence = first_outpoint(raw)
    if (
        count != 1
        or output_count(raw) != 1
        or spent != lock_txid
        or vout != int(lock_vout)
        or sequence != 0
        or version != struct.pack("<i", 2)
        or locktime != b"\x00\x00\x00\x00"
    ):
        raise LightConfigError("their spend does not use their lock")
    paid = output_paying(raw, dest_spk)
    if paid is None or paid[1] < _DUST or paid[1] + 10000 < int(amount):
        raise LightConfigError("their spend does not pay our address")


def check_their_lock(lock_raw, script, pkal, pkaf, amount):
    """Their lock must be the 2-of-2 for this bid and must pay exactly that amount."""
    if script != script_2of2(pkal, pkaf):
        raise LightConfigError("their lock script is not the 2-of-2")
    raw = lock_raw if isinstance(lock_raw, bytes) else bytes.fromhex(lock_raw)
    if raw[:4] != struct.pack("<i", 2) or raw[-4:] != b"\x00\x00\x00\x00":
        raise LightConfigError("their lock version or lock time is wrong")
    paid = output_paying(raw, p2wsh(script))
    if paid is None or paid[1] != int(amount):
        raise LightConfigError("their lock pays the wrong amount")
    return paid[0]


def _witness_extra(lengths):
    total = 1
    for size in lengths:
        total += 1 + int(size)
    return total + 2


def segwit_vsize(raw_len, lengths):
    extra = _witness_extra(lengths)
    return (int(raw_len) * 4 + extra + 3) // 4


def fee_matches(fee, raw_len, lengths, expected):
    """Connor accepts a fee rate that is at least the offer and less than 10 sat/kvB over."""
    if not isinstance(expected, int) or expected <= 0:
        return
    if fee <= 0:
        raise LightConfigError("their fee is missing")
    vsize = segwit_vsize(raw_len, lengths)
    if vsize <= 0:
        raise LightConfigError("their fee rate does not match the offer")
    actual = fee * 1000 // vsize
    if actual < expected or actual - expected >= 10:
        raise LightConfigError("their fee rate does not match the offer")


def check_leader_refund(refund_raw, lock_raw, script, pkal, leader_sig, is_unified, expected_sequence=None):
    """Their refund must spend their lock, and their signature must match it."""
    raw = refund_raw if isinstance(refund_raw, bytes) else bytes.fromhex(refund_raw)
    lock = lock_raw if isinstance(lock_raw, bytes) else bytes.fromhex(lock_raw)
    if raw[:4] != struct.pack("<i", 2) or raw[-4:] != b"\x00\x00\x00\x00":
        raise LightConfigError("their refund version or lock time is wrong")
    if first_script(raw) != b"":
        raise LightConfigError("their input script is not empty")
    spent_id, vout, count, _locktime, _version, sequence = first_outpoint(raw)
    if count != 1 or spent_id != txid_of(lock.hex()):
        raise LightConfigError("their refund does not spend their lock")
    if expected_sequence is not None and sequence != int(expected_sequence):
        raise LightConfigError("their refund sequence does not match the offer")
    value, found = output_at(lock, vout)
    if found != p2wsh(script):
        raise LightConfigError("their refund spends the wrong output")
    sighash_type = SIGHASH_UNIFIED if is_unified else SIGHASH_ALL
    if not leader_sig or leader_sig[-1] != sighash_type:
        raise LightConfigError("their refund signature uses the wrong sighash")
    digest = unified(raw, script, 0, value) if is_unified else bip143(raw, script, 0, value)
    if not verify_sig(pkal, digest, leader_sig[:-1]):
        raise LightConfigError("their refund signature does not verify")


def build_shared_spend(prev_txid, vout, value, shared_pub, dest_spk, is_unified):
    """Unsigned spend of our shared output back to our own address. Not broadcast."""
    if value <= _FEE + _DUST:
        raise LightConfigError("the shared output is too small to spend back")
    if len(dest_spk) != 22 or dest_spk[:2] != b"\x00\x14":
        raise LightConfigError("the refund address must be native segwit")
    pay = value - _FEE
    version = struct.pack("<i", 2)
    locktime = struct.pack("<I", 0)
    vin = _outpoint(prev_txid, int(vout)) + b"\x00" + struct.pack("<I", 0xFFFFFFFD)
    output = struct.pack("<q", pay) + _ser_string(dest_spk)
    raw = version + b"\x01" + vin + b"\x01" + output + locktime
    script_code = b"\x76\xa9\x14" + p2wpkh(shared_pub)[2:] + b"\x88\xac"
    digest = unified(raw, script_code, 0, value) if is_unified else bip143(raw, script_code, 0, value)
    return {
        "raw": raw.hex(),
        "sighash": digest.hex(),
        "type": SIGHASH_UNIFIED if is_unified else SIGHASH_ALL,
        "amount": pay,
    }
