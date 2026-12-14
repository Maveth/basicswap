# -*- coding: utf-8 -*-

# Runs inside the BasicSwap environment that has coincurve.ecdsaotves.
# The light relay sends one JSON object on stdin and reads one JSON object back.
# This is Connor's function. It is not reimplemented here.

import json
import sys

from coincurve.ecdsaotves import (
    ecdsaotves_dec_sig,
    ecdsaotves_enc_sign,
    ecdsaotves_enc_verify,
    ecdsaotves_rec_enc_key,
)


def main():
    request = json.loads(sys.stdin.read() or "{}")
    op = request.get("op")
    if op == "selftest":
        from coincurve.keys import PrivateKey

        sign_key = PrivateKey()
        enc_key = PrivateKey()
        msg = bytes.fromhex("11" * 32)
        ct = ecdsaotves_enc_sign(sign_key.secret, enc_key.public_key.format(), msg)
        ok = ecdsaotves_enc_verify(sign_key.public_key.format(), enc_key.public_key.format(), msg, ct)
        sig = ecdsaotves_dec_sig(enc_key.secret, ct)
        rec = ecdsaotves_rec_enc_key(enc_key.public_key.format(), ct, sig)
        sys.stdout.write(json.dumps({"ok": bool(ok and rec == enc_key.secret), "ct_len": len(ct)}))
        return 0
    if op == "sign":
        ct = ecdsaotves_enc_sign(
            bytes.fromhex(request["key"]),
            bytes.fromhex(request["encrypt_pub"]),
            bytes.fromhex(request["msg"]),
        )
        ok = ecdsaotves_enc_verify(
            bytes.fromhex(request["sign_pub"]),
            bytes.fromhex(request["encrypt_pub"]),
            bytes.fromhex(request["msg"]),
            ct,
        )
        sys.stdout.write(json.dumps({"ok": bool(ok), "ct": ct.hex()}))
        return 0
    if op == "verify":
        ok = ecdsaotves_enc_verify(
            bytes.fromhex(request["sign_pub"]),
            bytes.fromhex(request["encrypt_pub"]),
            bytes.fromhex(request["msg"]),
            bytes.fromhex(request["ct"]),
        )
        sys.stdout.write(json.dumps({"ok": bool(ok)}))
        return 0
    if op == "decrypt":
        sig = ecdsaotves_dec_sig(bytes.fromhex(request["key"]), bytes.fromhex(request["ct"]))
        sys.stdout.write(json.dumps({"ok": True, "sig": sig.hex()}))
        return 0
    if op == "recover":
        key = ecdsaotves_rec_enc_key(
            bytes.fromhex(request["encrypt_pub"]),
            bytes.fromhex(request["ct"]),
            bytes.fromhex(request["sig"]),
        )
        sys.stdout.write(json.dumps({"ok": True, "key": key.hex()}))
        return 0
    sys.stdout.write(json.dumps({"ok": False, "error": "unknown op"}))
    return 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        sys.stdout.write(json.dumps({"ok": False, "error": str(exc)}))
        raise SystemExit(1)
