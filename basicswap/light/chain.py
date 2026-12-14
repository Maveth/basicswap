# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

"""Attach the signer's signatures to the lock and remember its txid.

The witness does not change the txid. A lock with a missing signature is refused.
"""

import hashlib
import struct

from .config import LightConfigError


def _sha256d(data):
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def _varint(n):
    if n < 0xFD:
        return bytes((n,))
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    raise LightConfigError("transaction is too large")


def _read_varint(buf, index):
    if index >= len(buf):
        raise LightConfigError("lock transaction is too short")
    marker = buf[index]
    if marker < 0xFD:
        return marker, index + 1
    if marker == 0xFD and index + 3 <= len(buf):
        return struct.unpack_from("<H", buf, index + 1)[0], index + 3
    raise LightConfigError("lock transaction is too large")


def _split_unsigned(raw):
    if len(raw) < 10:
        raise LightConfigError("lock transaction is too short")
    version = raw[:4]
    index = 4
    vin_count, index = _read_varint(raw, index)
    if vin_count < 1 or vin_count > 252:
        raise LightConfigError("lock transaction has a bad input count")
    inputs = []
    for _ in range(vin_count):
        if index + 36 > len(raw):
            raise LightConfigError("lock transaction is too short")
        outpoint = raw[index:index + 36]
        index += 36
        script_len, index = _read_varint(raw, index)
        index += script_len + 4
        if index > len(raw):
            raise LightConfigError("lock transaction is too short")
        inputs.append(outpoint)
    vout_count, index = _read_varint(raw, index)
    if vout_count < 1 or vout_count > 252:
        raise LightConfigError("lock transaction has a bad output count")
    output_start = index
    for _ in range(vout_count):
        index += 8
        script_len, index = _read_varint(raw, index)
        index += script_len
        if index > len(raw):
            raise LightConfigError("lock transaction is too short")
    outputs = raw[output_start:index]
    locktime = raw[index:index + 4]
    if len(locktime) != 4 or index + 4 != len(raw):
        raise LightConfigError("lock transaction does not end at the lock time")
    return version, inputs, vout_count, outputs, locktime


def add_witness(raw_hex, stack):
    """Attach one input's witness. The txid does not change."""
    try:
        raw = bytes.fromhex(raw_hex)
    except ValueError as exc:
        raise LightConfigError("the transaction is not hex") from exc
    if raw[4:6] == b"\x00\x01":
        raise LightConfigError("the transaction already has a witness")
    version, inputs, _vout_count, _outputs, locktime = _split_unsigned(raw)
    if len(inputs) != 1:
        raise LightConfigError("the contract spend has more than one input")
    witness = bytes((len(stack),))
    for item in stack:
        witness += _varint(len(item)) + item
    return (version + b"\x00\x01" + raw[4:-4] + witness + locktime).hex()


def witness_item(raw_hex, item_n):
    """One witness item from the first input. Missing items return empty."""
    try:
        raw = bytes.fromhex(raw_hex)
    except ValueError as exc:
        raise LightConfigError("the transaction is not hex") from exc
    if len(raw) < 12 or raw[4:6] != b"\x00\x01":
        return b""
    index = 6
    _vin_count, index = _read_varint(raw, index)
    if index + 36 > len(raw):
        return b""
    index += 36
    script_len, index = _read_varint(raw, index)
    index += script_len + 4
    vout_count, index = _read_varint(raw, index)
    for _ in range(vout_count):
        index += 8
        script_len, index = _read_varint(raw, index)
        index += script_len
        if index > len(raw):
            return b""
    count, index = _read_varint(raw, index)
    if item_n >= count:
        return b""
    for current in range(count):
        size, index = _read_varint(raw, index)
        item = raw[index:index + size]
        index += size
        if current == item_n:
            return item
    return b""


def txid_of(raw_hex):
    raw = bytes.fromhex(raw_hex)
    _split_unsigned(raw)
    return _sha256d(raw)[::-1].hex()


def assemble_signed_tx(raw_hex, pubkey_hex, sigs):
    """Return the witness transaction and the txid of the unsigned lock."""
    try:
        raw = bytes.fromhex(raw_hex)
        pubkey = bytes.fromhex(pubkey_hex)
    except ValueError as exc:
        raise LightConfigError("the lock or its key is not hex") from exc
    if len(pubkey) != 33:
        raise LightConfigError("our lock key is not a compressed pubkey")
    version, inputs, vout_count, outputs, locktime = _split_unsigned(raw)
    by_index = {}
    if not isinstance(sigs, list):
        raise LightConfigError("the lock is missing a signature")
    for item in sigs:
        if not isinstance(item, dict) or not isinstance(item.get("index"), int) or not isinstance(item.get("sig"), str):
            raise LightConfigError("a signature is missing")
        try:
            blob = bytes.fromhex(item["sig"])
        except ValueError as exc:
            raise LightConfigError("a signature is not hex") from exc
        if len(blob) < 9 or blob[0] != 0x30:
            raise LightConfigError("a signature is not DER")
        by_index[item["index"]] = blob
    if set(by_index) != set(range(len(inputs))):
        raise LightConfigError("the lock is missing a signature")
    witness = b""
    for index in range(len(inputs)):
        sig = by_index[index]
        witness += bytes((2,)) + _varint(len(sig)) + sig + _varint(len(pubkey)) + pubkey
    vin = b"".join(outpoint + b"\x00" + struct.pack("<I", 0xFFFFFFFD) for outpoint in inputs)
    signed = version + b"\x00\x01" + bytes((len(inputs),)) + vin + bytes((vout_count,)) + outputs + witness + locktime
    return signed.hex(), txid_of(raw_hex)
