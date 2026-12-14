# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

"""Public secp256k1 checks. No private key is used.

add_pubkeys matches the sum of the two spend keys. verify_adaptor matches
Connor's ecdsaotves_enc_verify: the ciphertext is accepted or refused
without opening it.
"""

import hashlib

from .config import LightConfigError

_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_G = bytes.fromhex("0279BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798")


def _decompress(pub):
    if len(pub) != 33 or pub[0] not in (2, 3):
        raise LightConfigError("a shared key needs compressed pubkeys")
    x = int.from_bytes(pub[1:], "big")
    if x >= _P:
        raise LightConfigError("a shared key is not on the curve")
    y2 = (pow(x, 3, _P) + 7) % _P
    y = pow(y2, (_P + 1) // 4, _P)
    if pow(y, 2, _P) != y2:
        raise LightConfigError("a shared key is not on the curve")
    if (y & 1) != (pub[0] & 1):
        y = _P - y
    return x, y


def _compress(x, y):
    return bytes((2 + (y & 1),)) + int(x).to_bytes(32, "big")


def _add(left, right):
    if left is None:
        return right
    if right is None:
        return left
    x1, y1 = left
    x2, y2 = right
    if x1 == x2 and (y1 + y2) % _P == 0:
        return None
    if x1 == x2 and y1 == y2:
        slope = (3 * x1 * x1) * pow(2 * y1, -1, _P) % _P
    else:
        slope = (y2 - y1) * pow((x2 - x1) % _P, -1, _P) % _P
    x3 = (slope * slope - x1 - x2) % _P
    y3 = (slope * (x1 - x3) - y1) % _P
    return x3, y3


def _mul(point, scalar):
    scalar %= _N
    if scalar == 0 or point is None:
        return None
    result = None
    addend = point
    while scalar:
        if scalar & 1:
            result = _add(result, addend)
        addend = _add(addend, addend)
        scalar >>= 1
    return result


def add_pubkeys(left, right):
    """Point addition. The result is the pubkey of the two secrets added together."""
    point = _add(_decompress(left), _decompress(right))
    if point is None:
        raise LightConfigError("the shared key is the point at infinity")
    return _compress(*point)


def _scalar(data, secret):
    if len(data) != 32:
        return None
    value = int.from_bytes(data, "big")
    if secret and (value <= 0 or value >= _N):
        return None
    return value % _N


def pubkey_from_scalar(secret: bytes) -> bytes:
    """The public key of a 32-byte scalar. The scalar is not kept."""
    value = _scalar(secret, True)
    if value is None:
        raise LightConfigError("their view-key share is not a key")
    point = _mul(_decompress(_G), value)
    if point is None:
        raise LightConfigError("their view-key share is not a key")
    return _compress(*point)


def _verify_rs(pub, msg, r_value, s_value):
    if r_value <= 0 or r_value >= _N or s_value <= 0 or s_value > _N // 2:
        return False
    try:
        point_pub = _decompress(pub)
    except LightConfigError:
        return False
    message = int.from_bytes(msg, "big") % _N
    if message == 0:
        return False
    inverse = pow(s_value, -1, _N)
    left = _mul(_decompress(_G), message * inverse % _N)
    right = _mul(point_pub, r_value * inverse % _N)
    point = _add(left, right)
    return point is not None and point[0] % _N == r_value


def _der_rs(der):
    if len(der) < 8 or der[0] != 0x30 or der[2] != 0x02:
        return None
    r_len = der[3]
    r_end = 4 + r_len
    if r_end >= len(der) or der[r_end] != 0x02:
        return None
    s_len = der[r_end + 1]
    s_end = r_end + 2 + s_len
    if s_end != len(der):
        return None
    return int.from_bytes(der[4:r_end], "big"), int.from_bytes(der[r_end + 2:s_end], "big")


def verify_sig(pub, msg, der):
    """True when a low-S DER signature matches the 32-byte message."""
    if len(msg) != 32:
        return False
    parsed = _der_rs(der)
    if parsed is None:
        return False
    return _verify_rs(pub, msg, parsed[0], parsed[1])


def verify_compact(pub, msg, compact):
    """True for a 64-byte r||s signature, the form of a BasicSwap key proof."""
    if len(msg) != 32 or len(compact) != 64:
        return False
    return _verify_rs(pub, msg, int.from_bytes(compact[:32], "big"), int.from_bytes(compact[32:], "big"))


def verify_key_proof(proof, label, context):
    """True when proof is the pubkey plus its compact signature over label and context."""
    if len(proof) != 97 or not isinstance(label, str) or not isinstance(context, bytes):
        return False
    digest = hashlib.sha256(label.encode("utf-8") + proof[:33] + context).digest()
    return verify_compact(proof[:33], digest, proof[33:])


def verify_adaptor(sign_pub, encrypt_pub, msg, ciphertext):
    """True when the 196-byte ciphertext matches Connor's enc_verify."""
    try:
        sign = _decompress(sign_pub)
        encrypt = _decompress(encrypt_pub)
    except LightConfigError:
        return False
    if len(ciphertext) != 196 or len(msg) != 32:
        return False
    if ciphertext[:33] == _G or ciphertext[33:66] == _G:
        return False
    r1 = ciphertext[:33]
    r2 = ciphertext[33:66]
    k1 = ciphertext[98:131]
    k2 = ciphertext[131:164]
    if k1 in (_G, encrypt_pub) or k2 in (_G, encrypt_pub):
        return False
    s = _scalar(ciphertext[66:98], True)
    proof = _scalar(ciphertext[164:196], True)
    if s is None or proof is None:
        return False
    try:
        point_r1 = _decompress(r1)
        point_r2 = _decompress(r2)
    except LightConfigError:
        return False
    challenge = int.from_bytes(hashlib.sha256(ciphertext[:66] + ciphertext[98:164]).digest(), "big") % _N
    left = _add(_mul(_decompress(_G), proof), _mul(point_r1, challenge))
    right = _add(_mul(encrypt, proof), _mul(point_r2, challenge))
    if left is None or right is None:
        return False
    if _compress(*left) != k1 or _compress(*right) != k2:
        return False
    r2x = int.from_bytes(r2[1:], "big") % _N
    message = int.from_bytes(msg, "big") % _N
    if r2x == 0 or message == 0:
        return False
    combined = _add(_mul(_decompress(_G), message), _mul(sign, r2x))
    opened = _mul(combined, pow(s, -1, _N))
    return opened is not None and _compress(*opened) == r1
