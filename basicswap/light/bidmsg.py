# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

"""The taker's first message for a secp256k1 adaptor-signature offer.

Same object the node sends: XmrBidMessage. The spend-key proof is the
pubkey plus a 64-byte compact signature. Encryption and Nostr publishing
happen only after that proof and the maker's address exist.
"""

import base64
import hashlib
import sys

from .config import LightConfigError

_PROOF_MESSAGE = "proof kbsf owned for swap"
_BID_TYPE = 5  # MessageTypes.XMR_BID_FL, follower to leader
# The extension replaces this 32-byte slot with the view-key share before sealing.
# The share is a private key and must not be stored on the relay.
_VIEW_SLOT = b"\xa5" * 32
_B58 = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_ACCEPT_TYPE = 7  # MessageTypes.XMR_BID_ACCEPT_LF
_SPEND_TYPE = 9  # MessageTypes.XMR_BID_LOCK_SPEND_TX_LF
_RELEASE_TYPE = 10  # MessageTypes.XMR_BID_LOCK_RELEASE_LF


def _load_bid_class():
    path = "/mnt/Apps/src/basicswap"
    if path not in sys.path:
        sys.path.append(path)
    from basicswap.messages_npb import XmrBidMessage

    return XmrBidMessage


def particl_address(pubkey: bytes) -> str:
    """The Particl address a maker records as the sender and the recipient."""
    if len(pubkey) != 33:
        raise LightConfigError("a maker key must be a compressed pubkey")
    payload = hashlib.new("ripemd160", hashlib.sha256(pubkey).digest()).digest()
    data = bytes((0x38,)) + payload
    checksum = hashlib.sha256(hashlib.sha256(data).digest()).digest()[:4]
    number = int.from_bytes(data + checksum, "big")
    chars = []
    while number:
        number, rem = divmod(number, 58)
        chars.append(_B58[rem:rem + 1])
    pad = 0
    for byte in data + checksum:
        if byte != 0:
            break
        pad += 1
    return (b"1" * pad + b"".join(reversed(chars))).decode()


def proof_hash(pubkey: bytes, offer_id: bytes) -> bytes:
    if len(pubkey) != 33 or len(offer_id) != 28:
        raise LightConfigError("a bid proof needs the spend pubkey and the offer id")
    return hashlib.sha256(_PROOF_MESSAGE.encode("utf-8") + pubkey + offer_id).digest()


def _scaled_rate(numer: int, denom: int) -> int:
    """Same scale Connor uses: the ratio, rounded, times 1e8."""
    if denom <= 0 or numer <= 0:
        raise LightConfigError("the bid amounts must be positive")
    return (numer * 10**8 + denom // 2) // denom


def amounts_for_offer(recv: int, pay: int, offer_recv: int, offer_pay: int, negotiable: bool, min_recv: int) -> None:
    """Refuse a bid a maker would reject for size or price."""
    if recv <= 0 or pay <= 0 or offer_recv <= 0 or offer_pay <= 0:
        raise LightConfigError("the bid amounts must be positive")
    if recv > offer_recv:
        raise LightConfigError("the bid is larger than the offer")
    if not negotiable and (recv != offer_recv or pay != offer_pay):
        raise LightConfigError("this offer is for the whole amount")
    if min_recv > 0 and recv < min_recv:
        raise LightConfigError("the bid is below the offer minimum")
    bid_rate = _scaled_rate(pay, recv)
    offer_rate = _scaled_rate(offer_pay, offer_recv)
    if abs(bid_rate - offer_rate) > max(1, offer_rate // 10000):
        raise LightConfigError("the bid price does not match the offer")


def bid_payload(offer_id: bytes, amount: int, amount_to: int, pkaf: bytes, spend_pub: bytes, proof_sig: bytes, dest: bytes, message_nets: str, valid_for: int = 3600) -> bytes:
    """Plaintext the maker decrypts. proof_sig is 64 bytes over proof_hash."""
    if len(pkaf) != 33 or len(spend_pub) != 33 or len(proof_sig) != 64:
        raise LightConfigError("the bid keys are the wrong length")
    if len(dest) != 20:
        raise LightConfigError("the bid destination must be the 20-byte address hash")
    if amount <= 0 or amount_to <= 0:
        raise LightConfigError("the bid amounts must be positive")
    if valid_for < 600 or valid_for > 24 * 60 * 60:
        raise LightConfigError("the bid lifetime is outside the range a maker accepts")
    message = _load_bid_class()(
        protocol_version=10,
        offer_msg_id=offer_id,
        time_valid=int(valid_for),
        amount=int(amount),
        amount_to=int(amount_to),
        pkaf=pkaf,
        kbvf=_VIEW_SLOT,
        kbsf_dleag=spend_pub + proof_sig,
        dest_af=dest,
        message_nets=message_nets or "nostr",
    )
    return bytes((_BID_TYPE,)) + message.to_bytes()


def view_slot_still_in(plain_hex, plain_sha) -> bool:
    """True when a bid still carries the placeholder view key, or the extension did not show a different hash."""
    marker = ("3a20" + _VIEW_SLOT.hex()).lower()
    if not isinstance(plain_hex, str) or marker not in plain_hex.lower():
        return False
    if not isinstance(plain_sha, str) or len(plain_sha) != 64:
        return True
    try:
        given = bytes.fromhex(plain_sha)
        body = bytes.fromhex(plain_hex)
    except ValueError:
        return True
    return hashlib.sha256(body).digest() == given


def smsg_msgid(message: bytes) -> bytes:
    """Connor's smsgGetID: the timestamp, then ripemd160 of everything after the first 8 bytes."""
    if not isinstance(message, (bytes, bytearray)) or len(message) <= 108:
        raise LightConfigError("the sealed message is too short")
    stamp = int.from_bytes(message[11:19], "little")
    return stamp.to_bytes(8, "big") + hashlib.new("ripemd160", bytes(message[8:])).digest()


def event_msgid(event) -> bytes:
    """The bid id inside a sealed Nostr event. The content is the base64 smsg blob."""
    content = event.get("content") if isinstance(event, dict) else None
    if not isinstance(content, str) or not content:
        raise LightConfigError("the sealed message is missing")
    try:
        raw = base64.b64decode(content, validate=True)
    except Exception as exc:
        raise LightConfigError("the sealed message is not a message") from exc
    return smsg_msgid(raw)


def read_accept(payload: bytes) -> dict:
    """Fields from a maker accept. payload includes the type byte."""
    if not payload or payload[0] != _ACCEPT_TYPE:
        raise LightConfigError("the reply is not a bid accept")
    path = "/mnt/Apps/src/basicswap"
    if path not in sys.path:
        sys.path.append(path)
    from basicswap.messages_npb import XmrBidAcceptMessage

    parsed = XmrBidAcceptMessage()
    parsed.from_bytes(payload[1:])
    pkal = getattr(parsed, "pkal", b"") or b""
    if len(pkal) != 33:
        raise LightConfigError("the accept has no lock key")
    return {
        "bid_msg_id": getattr(parsed, "bid_msg_id", b"") or b"",
        "pkal": pkal,
        "kbvl": getattr(parsed, "kbvl", b"") or b"",
        "kbsl_dleag": getattr(parsed, "kbsl_dleag", b"") or b"",
        "a_lock_tx": getattr(parsed, "a_lock_tx", b"") or b"",
        "a_lock_tx_script": getattr(parsed, "a_lock_tx_script", b"") or b"",
        "a_lock_refund_tx": getattr(parsed, "a_lock_refund_tx", b"") or b"",
        "a_lock_refund_tx_script": getattr(parsed, "a_lock_refund_tx_script", b"") or b"",
        "a_lock_refund_spend_tx": getattr(parsed, "a_lock_refund_spend_tx", b"") or b"",
        "al_lock_refund_tx_sig": getattr(parsed, "al_lock_refund_tx_sig", b"") or b"",
    }


def read_followup(payload: bytes) -> dict:
    """The leader's spend transaction or the release ciphertext."""
    if not payload:
        raise LightConfigError("the reply is empty")
    path = "/mnt/Apps/src/basicswap"
    if path not in sys.path:
        sys.path.append(path)
    if payload[0] == _SPEND_TYPE:
        from basicswap.messages_npb import XmrBidLockSpendTxMessage

        parsed = XmrBidLockSpendTxMessage()
        parsed.from_bytes(payload[1:])
        return {
            "kind": "spend",
            "bid_msg_id": getattr(parsed, "bid_msg_id", b"") or b"",
            "a_lock_spend_tx": getattr(parsed, "a_lock_spend_tx", b"") or b"",
            "kal_sig": getattr(parsed, "kal_sig", b"") or b"",
        }
    if payload[0] == _RELEASE_TYPE:
        from basicswap.messages_npb import XmrBidLockReleaseMessage

        parsed = XmrBidLockReleaseMessage()
        parsed.from_bytes(payload[1:])
        return {
            "kind": "release",
            "bid_msg_id": getattr(parsed, "bid_msg_id", b"") or b"",
            "esig": getattr(parsed, "al_lock_spend_tx_esig", b"") or b"",
        }
    raise LightConfigError("the reply is not a spend or a release")


def sigs_payload(bid_msg_id: bytes, adaptor_ct: bytes, refund_sig: bytes) -> bytes:
    """MSG3L, the follower's reply. Type byte is XMR_BID_TXN_SIGS_FL."""
    if len(adaptor_ct) != 196 or not bid_msg_id or not refund_sig:
        raise LightConfigError("the follower reply is incomplete")
    path = "/mnt/Apps/src/basicswap"
    if path not in sys.path:
        sys.path.append(path)
    from basicswap.messages_npb import XmrBidLockTxSigsMessage

    message = XmrBidLockTxSigsMessage(
        bid_msg_id=bid_msg_id,
        af_lock_refund_spend_tx_esig=adaptor_ct,
        af_lock_refund_tx_sig=refund_sig,
    )
    return bytes((8,)) + message.to_bytes()
