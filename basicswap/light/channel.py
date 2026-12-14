# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

"""Encrypted session between the light relay and the signer extension.

The website is not a party to this channel. A pairing code is checked
once, then both sides derive an AES-GCM key from X25519.
"""

import json
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import NoEncryption
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

_SALT = b"basicswap-light-v1"
_INFO = b"channel"
_NONCE_LEN = 12


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


class Channel:
    def __init__(self):
        self._install(X25519PrivateKey.generate())

    @classmethod
    def from_private(cls, raw: bytes):
        """Rebuild the server side of a channel. The extension keeps its own key."""
        if not isinstance(raw, (bytes, bytearray)) or len(raw) != 32:
            raise ValueError("channel key must be 32 bytes")
        channel = cls.__new__(cls)
        channel._install(X25519PrivateKey.from_private_bytes(bytes(raw)))
        return channel

    def _install(self, private):
        self._private = private
        self.public = private.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        self._peer = None
        self._key = None
        self.approval_key = None
        self.approval_public = None

    def private_bytes(self) -> bytes:
        return self._private.private_bytes(
            serialization.Encoding.Raw,
            serialization.PrivateFormat.Raw,
            NoEncryption(),
        )

    @property
    def peer_public(self):
        return self._peer

    def pair(self, peer_public: bytes, approval_public: bytes):
        if len(peer_public) != 32 or len(approval_public) != 32:
            raise ValueError("peer keys must be 32 bytes")
        peer = X25519PublicKey.from_public_bytes(peer_public)
        shared = self._private.exchange(peer)
        self._key = HKDF(
            algorithm=hashes.SHA256(), length=32, salt=_SALT, info=_INFO
        ).derive(shared)
        self._peer = peer_public
        self.approval_public = approval_public
        self.approval_key = Ed25519PublicKey.from_public_bytes(approval_public)

    @property
    def paired(self) -> bool:
        return self._key is not None

    def seal(self, obj) -> bytes:
        if self._key is None:
            raise RuntimeError("channel is not paired")
        nonce = os.urandom(_NONCE_LEN)
        body = AESGCM(self._key).encrypt(nonce, canonical(obj), None)
        return nonce + body

    def open(self, blob: bytes):
        if self._key is None:
            raise RuntimeError("channel is not paired")
        if len(blob) < _NONCE_LEN + 16:
            raise ValueError("message is too short")
        nonce, body = blob[:_NONCE_LEN], blob[_NONCE_LEN:]
        try:
            raw = AESGCM(self._key).decrypt(nonce, body, None)
        except InvalidTag as exc:
            raise ValueError("message failed to decrypt") from exc
        return json.loads(raw.decode("utf-8"))

    def approval_valid(self, request, signature: bytes) -> bool:
        if self.approval_key is None or not isinstance(signature, bytes):
            return False
        try:
            self.approval_key.verify(signature, canonical(request))
        except Exception:
            return False
        return True
