# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

"""BIP143 sighash, the same preimage Connor's swapSignatureHash hashes.

No private key is involved.
"""

import hashlib
import struct

from .config import LightConfigError

SIGHASH_ALL = 1


def _sha256d(data):
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def _read_varint(buf, index):
    marker = buf[index]
    if marker < 0xFD:
        return marker, index + 1
    if marker == 0xFD:
        return struct.unpack_from("<H", buf, index + 1)[0], index + 3
    raise LightConfigError("transaction is too large")


def _split(raw):
    if raw[4:6] == b"\x00\x01":
        raise LightConfigError("the sighash wants the transaction without witness data")
    index = 4
    vin_count, index = _read_varint(raw, index)
    inputs = []
    for _ in range(vin_count):
        prevout = raw[index:index + 36]
        index += 36
        script_len, index = _read_varint(raw, index)
        index += script_len
        sequence = raw[index:index + 4]
        index += 4
        inputs.append((prevout, sequence))
    vout_count, index = _read_varint(raw, index)
    outputs = []
    for _ in range(vout_count):
        start = index
        index += 8
        script_len, index = _read_varint(raw, index)
        index += script_len
        outputs.append(raw[start:index])
    locktime = raw[index:index + 4]
    if len(locktime) != 4:
        raise LightConfigError("transaction is too short")
    return inputs, outputs, locktime


def _script_code(script):
    length = len(script)
    if length < 0xFD:
        return bytes((length,)) + script
    return b"\xfd" + struct.pack("<H", length) + script


def bip143(raw, script, input_n, amount, hashtype=SIGHASH_ALL):
    inputs, outputs, locktime = _split(raw)
    if input_n >= len(inputs):
        raise LightConfigError("the signature input is missing")
    prevouts = b"".join(prev for prev, _seq in inputs)
    sequences = b"".join(seq for _prev, seq in inputs)
    hash_prevouts = _sha256d(prevouts)
    hash_sequence = _sha256d(sequences)
    hash_outputs = _sha256d(b"".join(outputs))
    prevout, sequence = inputs[input_n]
    preimage = b"".join([
        raw[:4],
        hash_prevouts,
        hash_sequence,
        prevout,
        _script_code(script),
        struct.pack("<q", int(amount)),
        sequence,
        hash_outputs,
        locktime,
        struct.pack("<I", hashtype),
    ])
    return _sha256d(preimage)


def _sha256(data):
    return hashlib.sha256(data).digest()


def _ser_string(data):
    length = len(data)
    if length < 0xFD:
        return bytes((length,)) + data
    return b"\xfd" + struct.pack("<H", length) + data


def _output_parts(item):
    value = struct.unpack_from("<q", item, 0)[0]
    length, index = _read_varint(item, 8)
    return value, item[index:index + length]


def output_value(raw, vout):
    _inputs, outputs, _locktime = _split(raw)
    if vout >= len(outputs):
        raise LightConfigError("the spent output is missing")
    value, _script = _output_parts(outputs[vout])
    return value


def output_at(raw, vout):
    """Value and script of one output. raw may include no witness."""
    if isinstance(raw, str):
        raw = bytes.fromhex(raw)
    _inputs, outputs, _locktime = _split(raw)
    if vout >= len(outputs):
        raise LightConfigError("the spent output is missing")
    return _output_parts(outputs[vout])


def output_paying(raw, script):
    """Index and value of the output that pays script."""
    if isinstance(raw, str):
        raw = bytes.fromhex(raw)
    _inputs, outputs, _locktime = _split(raw)
    for number, item in enumerate(outputs):
        value, found = _output_parts(item)
        if found == script:
            return number, value
    return None


def output_count(raw):
    if isinstance(raw, str):
        raw = bytes.fromhex(raw)
    _inputs, outputs, _locktime = _split(raw)
    return len(outputs)


def first_script(raw):
    """The scriptSig of the first input. Segwit contract inputs are empty."""
    if isinstance(raw, str):
        raw = bytes.fromhex(raw)
    index = 6 if raw[4:6] == b"\x00\x01" else 4
    _count, index = _read_varint(raw, index)
    index += 36
    length, index = _read_varint(raw, index)
    return raw[index:index + length]


def first_outpoint(raw):
    """txid, vout, input count, locktime, version, and sequence of an unsigned transaction."""
    if isinstance(raw, str):
        raw = bytes.fromhex(raw)
    inputs, _outputs, locktime = _split(raw)
    prev, sequence = inputs[0]
    txid = prev[:32][::-1].hex()
    vout = struct.unpack_from("<I", prev, 32)[0]
    return txid, vout, len(inputs), locktime, raw[:4], struct.unpack("<I", sequence)[0]


def spent_value(spending, funding):
    inputs, _outputs, _locktime = _split(spending)
    vout = struct.unpack_from("<I", inputs[0][0], 32)[0]
    return output_value(funding, vout)


def unified(raw, script, input_n, amount):
    """XBT contract sighash. One input. Tag UnifiedSighash, type 0x21."""
    inputs, outputs, locktime = _split(raw)
    if input_n != 0 or len(inputs) != 1:
        raise LightConfigError("an XBT swap signature needs one input")
    version = struct.unpack_from("<i", raw, 0)[0]
    prevout, sequence = inputs[0]
    if len(script) == 25 and script[:3] == b"\x76\xa9\x14" and script[-2:] == b"\x88\xac":
        spent = b"\x00\x14" + script[3:23]
    else:
        spent = b"\x00\x20" + _sha256(script)
    tag = _sha256(b"UnifiedSighash")
    return _sha256(b"".join([
        tag,
        tag,
        bytes((0, 0x21)),
        struct.pack("<iIB", version, struct.unpack("<I", locktime)[0], 0),
        _sha256(prevout),
        _sha256(struct.pack("<q", int(amount))),
        _sha256(_ser_string(spent)),
        _sha256(sequence),
        _sha256(b"".join(outputs)),
        struct.pack("<BI", 1, input_n),
        _ser_string(script),
    ]))
