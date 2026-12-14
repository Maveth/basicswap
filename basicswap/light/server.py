# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

"""HTTP front for the light relay.

/v1/info and /v1/pair are the only open calls. Everything after pairing
arrives sealed. /v1/ask is accepted only from the same machine, so a
public website cannot enqueue a signature by itself.
"""

import hashlib
import json
import re
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .backends import (
    BackendError,
    address_balance,
    broadcast_tx,
    chain_up,
    coin_or_raise,
    electrum_utxos,
    lookup_tx,
    raw_tx,
    tx_status,
)
from .bidmsg import (
    amounts_for_offer,
    bid_payload,
    event_msgid,
    view_slot_still_in,
    particl_address,
    read_accept,
    read_followup,
    sigs_payload,
)
from .sighash import spent_value
from .chain import add_witness, assemble_signed_tx, txid_of, witness_item
from .connor import (
    check_accept,
    check_claim,
    contract_sighash,
    payment_fee,
    sum_pubkeys,
    verify_adaptor_tx,
    verify_refund_sig,
    wallet_sighashes,
)
from .coins import coin_id, not_ready, pair_ready, receive_leg, site_trades, type_byte, uses_unified
from .locktx import build_payment, build_shared_spend, check_claim_spend, p2wpkh
from .pubkey import pubkey_from_scalar, verify_adaptor, verify_compact, verify_key_proof
from .channel import Channel
from .config import LightConfigError
from .inbox import Inbox
from .relay import RelayError, check_event, event_message
from .sessions import load_sessions, write_sessions
from .store import SwapStore
from .swaps import advance, apply_watch, open_swap, public_swap, settle_claim

_PURPOSES = ("bid", "lock", "refund", "claim")
_TXID = re.compile(r"^[0-9a-fA-F]{64}$")
_MAX_BODY = 256 * 1024


class Signer:
    """One extension. Its channel key cannot open another signer's box."""

    def __init__(self, channel=None):
        self.channel = channel or Channel()
        self.pending = {}
        self.approved = {}
        self.swaps = {}
        self.approval = "auto"
        self.owner = ""
        self.outbox = {}
        self.sent = {}
        self.challenge = ""
        self.wallet = ""


def _user_from(saved):
    saved = saved if isinstance(saved, dict) else {}
    user = {"online": False}
    for key in ("swaps", "pending", "approved", "outbox", "sent"):
        value = saved.get(key)
        user[key] = value if isinstance(value, dict) else {}
    return user


class LightState:
    def __init__(self, config, sender=None, opener=None, store_path=None, network=None, session_path=None):
        self.config = config
        self.signers = {}
        self.users = {}
        self.pair_code = secrets.token_hex(16)
        self.tickets = {}
        self.sender = sender
        self.opener = opener
        self.network = network
        self.inbox = Inbox()
        self.store = SwapStore(store_path) if store_path else None
        self.session_path = session_path
        self.sessions_writable = True
        self._lock = threading.Lock()
        self._stop = threading.Event()
        if self.store is not None:
            for owner, row in list(self.store.rows.items()):
                self.users[owner] = _user_from(row)
        self._load_sessions()

    def _load_sessions(self):
        """A missing file is fine. A file that cannot be read is left untouched."""
        if not self.session_path:
            return
        loaded = load_sessions(self.session_path)
        if loaded is None:
            self.sessions_writable = False
            return
        for signer_id, record in loaded.items():
            try:
                self._adopt_session(signer_id, record)
            except (TypeError, ValueError, KeyError):
                continue

    def _adopt_session(self, signer_id, record):
        if not isinstance(signer_id, str) or not signer_id or len(signer_id) > 64:
            raise ValueError("signer id")
        if any(ch not in "0123456789abcdef" for ch in signer_id.lower()):
            raise ValueError("signer id")
        if not isinstance(record, dict):
            raise ValueError("session")
        channel = Channel.from_private(bytes.fromhex(record["private"]))
        channel.pair(bytes.fromhex(record["peer"]), bytes.fromhex(record["approval"]))
        signer = Signer(channel)
        challenge = record.get("challenge") or ""
        wallet = record.get("wallet") or ""
        if not isinstance(challenge, str) or not isinstance(wallet, str):
            raise ValueError("session")
        signer.challenge = challenge[:128]
        signer.wallet = wallet[:128]
        mode = record.get("approval_mode")
        if mode in ("auto", "manual"):
            signer.approval = mode
        owner = record.get("owner") or ""
        if owner:
            if not isinstance(owner, str) or len(owner) > 128:
                raise ValueError("session")
            self.bind(owner, signer)
        self.signers[signer_id] = signer

    def save_sessions(self):
        """Caller holds self._lock. The swap files never receive this key."""
        if not self.session_path or not self.sessions_writable:
            return
        signers = {}
        for signer_id, signer in self.signers.items():
            peer = signer.channel.peer_public
            approval = signer.channel.approval_public
            if not isinstance(peer, bytes) or not isinstance(approval, bytes):
                continue
            if not signer.channel.paired:
                continue
            signers[signer_id] = {
                "private": signer.channel.private_bytes().hex(),
                "peer": peer.hex(),
                "approval": approval.hex(),
                "owner": signer.owner,
                "wallet": signer.wallet,
                "challenge": signer.challenge,
                "approval_mode": signer.approval if signer.approval in ("auto", "manual") else "auto",
            }
        write_sessions(self.session_path, signers)

    def persist(self, signer):
        """Caller holds self._lock. A failed write leaves the previous file intact."""
        if self.store is None or not signer.owner:
            return
        self.store.write(
            signer.owner,
            signer.swaps,
            signer.pending,
            signer.approved,
            getattr(signer, "outbox", {}),
            getattr(signer, "sent", {}),
        )

    def persist_user(self, owner):
        """Caller holds self._lock."""
        user = self.users.get(owner)
        if self.store is None or user is None:
            return
        self.store.write(owner, user["swaps"], user["pending"], user["approved"], user["outbox"], user["sent"])

    def bind(self, owner, signer):
        """Attach this connection to the user's trades. Caller holds self._lock."""
        user = self.users.get(owner)
        if user is None:
            saved = self.store.read(owner) if self.store is not None else None
            user = _user_from(saved)
            self.users[owner] = user
        signer.owner = owner
        signer.swaps = user["swaps"]
        signer.pending = user["pending"]
        signer.approved = user["approved"]
        signer.outbox = user["outbox"]
        signer.sent = user["sent"]
        user["online"] = True
        for sid, item in list(self.signers.items()):
            if item is not signer and item.owner == owner:
                self.signers.pop(sid, None)

    def wallet_owner(self, message_public):
        """The trades belong to the message key, not to the browser connection."""
        raw = str(message_public or "").strip().lower()
        if not raw or any(ch not in "0123456789abcdef" for ch in raw):
            return ""
        if raw in self.users:
            return raw
        xonly = raw[2:] if len(raw) == 66 else raw
        if len(xonly) != 64:
            return raw if len(raw) in (64, 66) else ""
        for owner, user in self.users.items():
            if owner == xonly or owner == raw:
                return owner
            for swap in (user.get("swaps") or {}).values():
                if not isinstance(swap, dict):
                    continue
                ev = swap.get("bid_event") or {}
                if str(ev.get("pubkey") or "").lower() == xonly:
                    return owner
                if str(swap.get("msg_pub") or "").lower() in (raw, xonly):
                    return owner
        return raw

    def restore(self, owner, signer):
        self.bind(owner, signer)

    def disconnect(self, signer):
        """Drop the live session and keep the user's trades. Caller holds self._lock."""
        for sid, item in list(self.signers.items()):
            if item is not signer:
                continue
            self.signers.pop(sid, None)
            for code, ticket in list(self.tickets.items()):
                if isinstance(ticket, dict) and ticket.get("signer_id") == sid:
                    self.tickets.pop(code, None)
            break
        user = self.users.get(signer.owner)
        if user is not None:
            user["online"] = False
        self.persist(signer)
        self.save_sessions()

    def durable(self, signer, swap_id):
        """True only when this swap's recovery is already on disk."""
        if self.store is None or not signer.owner:
            return False
        return self.store.has_recovery(signer.owner, swap_id)

    def enqueue(self, signer, swap_id, event):
        """Queue one already-signed event on that user's trade. Caller holds self._lock."""
        if swap_id not in signer.swaps:
            raise LightConfigError("that trade is not on this connection")
        if not self.durable(signer, swap_id):
            raise LightConfigError("the trade record is not saved")
        sent = signer.sent.setdefault(swap_id, [])
        box = signer.outbox.setdefault(swap_id, [])
        if event["id"] in sent or any(item.get("id") == event["id"] for item in box):
            return
        box.append(event)
        self.persist(signer)

    def flush_outbox(self, owner):
        """Send queued events for one user. The event stays queued if every relay refuses it."""
        with self._lock:
            user = self.users.get(owner)
            if user is None:
                return {"forwarded": False, "queued": 0, "reason": "nothing is waiting"}
            jobs = []
            for swap_id, events in user["outbox"].items():
                if not isinstance(events, list) or swap_id not in user["swaps"]:
                    continue
                if self.store is None or not self.store.has_recovery(owner, swap_id):
                    continue
                jobs.extend((swap_id, event) for event in events)
            relays = list(self.config["nostr_relays"])
            sender = self.sender
        if not jobs:
            return {"forwarded": False, "queued": 0, "reason": "nothing is waiting"}
        if not relays or sender is None:
            return {"forwarded": False, "queued": len(jobs), "reason": "no nostr relay is configured"}
        sent_ids = []
        last_error = ""
        for swap_id, event in jobs:
            frame = event_message(event)
            accepted = False
            for url in relays:
                try:
                    sender(url, frame)
                    accepted = True
                except Exception as exc:
                    last_error = str(exc)
            if accepted:
                sent_ids.append((swap_id, event["id"]))
        with self._lock:
            user = self.users[owner]
            for swap_id, event_id in sent_ids:
                box = user["outbox"].get(swap_id) or []
                user["outbox"][swap_id] = [item for item in box if item.get("id") != event_id]
                done = user["sent"].setdefault(swap_id, [])
                if event_id not in done:
                    done.append(event_id)
            self.persist_user(owner)
            queued = sum(len(items) for items in user["outbox"].values() if isinstance(items, list))
        result = {"forwarded": bool(sent_ids), "queued": queued, "sent": [event_id for _, event_id in sent_ids]}
        if last_error and not sent_ids:
            result["reason"] = last_error
        elif not sent_ids:
            result["reason"] = "the relay did not accept the event"
        return result

    def note_sealed(self, signer, swap_id, event, plain_sha=""):
        """Store a sealed bid or reply. With send on, queue it. The key stays in the extension."""
        with self._lock:
            swap = signer.swaps.get(swap_id) if isinstance(swap_id, str) else None
            if not swap:
                raise LightConfigError("that trade is not on this connection")
            swap["sealed_event"] = event
            kind = "reply" if swap.get("reply_plain") else "bid"
            swap[kind + "_event"] = event
            if kind == "bid":
                try:
                    swap["bid_msg_id"] = event_msgid(event).hex()
                except LightConfigError:
                    pass
            if not self.config.get("send"):
                swap["detail"] = "The message is sealed. It stays here until sending is turned on."
                self.persist(signer)
                return False
            if kind == "bid" and view_slot_still_in(swap.get("bid_plain") or "", plain_sha):
                swap["detail"] = "The view-key share is still the placeholder. The bid was not sent."
                self.persist(signer)
                return False
            self.persist(signer)
            try:
                self.enqueue(signer, swap_id, event)
            except LightConfigError:
                swap["detail"] = "The message is sealed and saved. It was not sent."
                return False
            swap["detail"] = "The message is sealed and waiting to be sent."
            self.persist(signer)
            return True

    def _release_hold(self, user, swap):
        """Let our payment go out only after the reply was sent and their lock confirmed."""
        if not self.config.get("send") or not swap.get("their_lock_ok") or not swap.get("our_lock_hold") or not swap.get("signed_tx"):
            return False
        if int(swap.get("their_lock_confs") or 0) < 1:
            return False
        event = swap.get("reply_event") or {}
        sent = (user.get("sent") or {}).get(swap.get("id")) or []
        if not event.get("id") or event.get("id") not in sent:
            return False
        swap["our_lock_hold"] = False
        swap["detail"] = "The reply was sent and their lock is confirmed. Our payment is next."
        return True

    def publish_saved(self, owner, swap_id, raw_key, flag, coin_key, detail):
        """Broadcast one saved transaction. Sending stays off unless the config says send."""
        if not self.config.get("send"):
            return
        with self._lock:
            user = self.users.get(owner) or {}
            swap = (user.get("swaps") or {}).get(swap_id)
            if not swap or not swap.get(raw_key) or swap.get(flag):
                return
            raw = swap[raw_key]
            name = str(swap.get(coin_key) or "")
            coin = self.config["coins"].get(name)
        try:
            if self.network is not None:
                self.network("broadcast", name, raw)
            elif coin is not None:
                broadcast_tx(coin, raw, opener=self.opener)
            else:
                raise BackendError("no backend")
        except BackendError as exc:
            with self._lock:
                swap[flag] = True
                swap["detail"] = "The network refused it. It is saved and was not accepted."
                swap[flag + "_error"] = str(exc)
                self.persist_user(owner)
            return
        with self._lock:
            swap[flag] = True
            swap["detail"] = detail
            if flag == "claim_sent":
                swap["state"] = "complete"
            self.persist_user(owner)

    def _public_pairs(self):
        pairs = self.config.get("pairs")
        return pairs if isinstance(pairs, list) else None

    def info(self):
        body = {
            "service": "basicswap-light",
            "wallets": False,
            "amm": False,
            "send": bool(self.config.get("send")),
            "paired": bool(self.signers),
            "signers": len(self.signers),
            "coins": {name: coin["backend"] for name, coin in self.config["coins"].items()},
            "nostr_relays": len(self.config["nostr_relays"]),
        }
        pairs = self._public_pairs()
        if pairs is not None:
            body["pairs"] = pairs
        return body

    def _swap_coin(self, swap):
        recovery = swap.get("recovery") or {}
        name = str(recovery.get("pay_coin") or swap.get("coin") or "").lower()
        return name, self.config["coins"].get(name)

    def publish_lock(self, owner, swap_id):
        with self._lock:
            user = self.users.get(owner) or {}
            swap = (user.get("swaps") or {}).get(swap_id)
            if (
                not swap
                or not swap.get("signed_tx")
                or swap.get("broadcast")
                or swap.get("broadcast_refused")
                or swap.get("our_lock_hold")
            ):
                return
            raw = swap["signed_tx"]
            name, coin = self._swap_coin(swap)
        if coin is None:
            with self._lock:
                swap["broadcast_refused"] = "no backend"
                swap["detail"] = "The lock is saved. This relay has no connection for that coin."
                self.persist_user(owner)
            return
        try:
            if self.network is not None:
                sent = self.network("broadcast", name, raw)
            else:
                sent = broadcast_tx(coin, raw, opener=self.opener)
        except BackendError as exc:
            text = str(exc)
            with self._lock:
                if "already" in text.lower():
                    swap["broadcast"] = True
                    swap["state"] = "watching"
                    swap["detail"] = "The lock is already on the network. The server is watching it."
                else:
                    swap["broadcast_refused"] = text
                    swap["detail"] = "The network refused the lock. It is saved and was not accepted."
                self.persist_user(owner)
            return
        with self._lock:
            if isinstance(sent, str) and len(sent) == 64:
                swap["txid"] = sent
            swap["broadcast"] = True
            swap["state"] = "watching"
            swap["confirmations"] = 0
            swap["detail"] = "The lock is on the network. The server is watching it."
            self.persist_user(owner)

    def watch_lock(self, owner, swap_id):
        with self._lock:
            user = self.users.get(owner) or {}
            swap = (user.get("swaps") or {}).get(swap_id)
            if not swap or not swap.get("broadcast") or not swap.get("txid"):
                return
            if int(swap.get("confirmations") or 0) >= 6:
                return
            txid = swap["txid"]
            name, coin = self._swap_coin(swap)
        if coin is None and self.network is None:
            return
        try:
            if self.network is not None:
                view = self.network("watch", name, txid)
            else:
                view = tx_status(coin, txid, opener=self.opener)
        except BackendError:
            return
        with self._lock:
            if apply_watch(swap, view):
                self.persist_user(owner)

    def walk_once(self):
        with self._lock:
            changed = []
            waiting = []
            sends = []
            watches = []
            theirs = []
            ours = []
            refunds = []
            claims = []
            returns = []
            for owner, user in self.users.items():
                moved = False
                for swap in user["swaps"].values():
                    if advance(swap):
                        moved = True
                    if settle_claim(swap):
                        moved = True
                    if self._release_hold(user, swap):
                        moved = True
                    if (
                        swap.get("signed_tx")
                        and not swap.get("broadcast")
                        and not swap.get("broadcast_refused")
                        and not swap.get("our_lock_hold")
                    ):
                        sends.append((owner, swap["id"]))
                    claimed = swap.get("claim_sent") and not swap.get("claim_sent_error")
                    if (
                        not claimed
                        and swap.get("broadcast")
                        and swap.get("txid")
                        and int(swap.get("confirmations") or 0) < 6
                    ):
                        watches.append((owner, swap["id"]))
                    if swap.get("their_lock_txid") and int(swap.get("their_lock_confs") or 0) < 6:
                        theirs.append((owner, swap["id"]))
                    if (
                        int(swap.get("their_lock_confs") or 0) >= 1
                        and not swap.get("our_lock_raw")
                        and not swap.get("our_lock_prompt")
                    ):
                        ours.append((owner, swap["id"]))
                    if swap.get("broadcast") and swap.get("shared_pub") and swap.get("our_lock_raw") and not swap.get("refund_spend_raw"):
                        _remember_refund_spend(swap)
                        if not swap.get("refund_spend_raw"):
                            swap["refund_error"] = "The return of our coins could not be prepared."
                            moved = True
                        elif swap.get("refund_error"):
                            swap.pop("refund_error", None)
                            moved = True
                    if swap.get("their_refund_spend_txid") and swap.get("refund_spend_raw") and not swap.get("refund_prompt"):
                        refunds.append((owner, swap["id"]))
                    if self.config.get("send") and swap.get("claim_tx") and not swap.get("claim_sent"):
                        claims.append((owner, swap["id"]))
                    if self.config.get("send") and swap.get("refund_spend_signed") and not swap.get("refund_sent"):
                        returns.append((owner, swap["id"]))
                if moved:
                    changed.append(owner)
                    self.persist_user(owner)
                if any(isinstance(items, list) and items for items in user["outbox"].values()):
                    waiting.append(owner)
            # One pass must not block every user behind one slow coin call.
            sends = sends[:20]
            watches = watches[:20]
            theirs = theirs[:20]
            ours = ours[:20]
            refunds = refunds[:20]
            claims = claims[:20]
            returns = returns[:20]
        for owner, swap_id in sends:
            self.publish_lock(owner, swap_id)
        for owner, swap_id in watches:
            self.watch_lock(owner, swap_id)
        for owner, swap_id in theirs:
            self.watch_their_lock(owner, swap_id)
        for owner, swap_id in ours:
            self.prepare_our_lock(owner, swap_id)
        for owner, swap_id in refunds:
            self.watch_refund_open(owner, swap_id)
        for owner, swap_id in claims:
            self.publish_saved(owner, swap_id, "claim_tx", "claim_sent", "receive_coin", "The claim is on the network.")
        for owner, swap_id in returns:
            self.publish_saved(owner, swap_id, "refund_spend_signed", "refund_sent", "pay_coin", "Our coins were sent back to our address.")
        for owner in waiting:
            self.flush_outbox(owner)
        return len(changed)

    def watch_their_lock(self, owner, swap_id):
        with self._lock:
            user = self.users.get(owner) or {}
            swap = (user.get("swaps") or {}).get(swap_id)
            if not swap or not swap.get("their_lock_txid"):
                return
            txid = swap["their_lock_txid"]
            coin_name = str(swap.get("receive_coin") or "xbt")
            coin = self.config["coins"].get(coin_name)
        if coin is None and self.network is None:
            return
        try:
            if self.network is not None:
                view = self.network("watch", coin_name, txid)
            else:
                view = tx_status(coin, txid, opener=self.opener)
        except BackendError:
            return
        with self._lock:
            if not isinstance(view, dict) or not view.get("found"):
                return
            confs = int(view.get("confirmations") or 0)
            if swap.get("their_lock_confs") == confs:
                return
            swap["their_lock_confs"] = confs
            if not swap.get("txid") and not swap.get("broadcast"):
                if confs > 0:
                    swap["detail"] = "Their lock is confirmed. Our lock is next."
                else:
                    swap["detail"] = "Their lock is in the mempool. The server is watching it."
            self.persist_user(owner)

    def prepare_our_lock(self, owner, swap_id):
        with self._lock:
            user = self.users.get(owner) or {}
            swap = (user.get("swaps") or {}).get(swap_id)
            if not swap or swap.get("our_lock_raw") or swap.get("our_lock_prompt"):
                return
            if not swap.get("their_lock_ok") or not swap.get("adaptor_ct"):
                return
            coin_name = str(swap.get("pay_coin") or "")
            scripthash = swap.get("scripthash") or ""
            our_pk = swap.get("our_pubkey") or ""
            spend_pub = swap.get("spend_pub") or ""
            their_spend = swap.get("their_spend_pub") or ""
            change_spk = swap.get("spk") or ""
            pay_sats = int(swap.get("pay_sats") or 0)
            address = (swap.get("recovery") or {}).get("address") or ""
            fee_rate = int(swap.get("b_fee_rate") or 0)
            coin = self.config["coins"].get(coin_name)
        if not coin or not scripthash or not our_pk or not spend_pub or not their_spend or not change_spk or pay_sats <= 0:
            return
        try:
            shared = sum_pubkeys(coin_name, spend_pub, their_spend)
            utxos = electrum_utxos(coin, scripthash)
            dest = p2wpkh(shared)
            change = bytes.fromhex(change_spk)
            guess = max(2000, (fee_rate * 400 + 999) // 1000) if fee_rate else 2000
            built = build_payment(utxos, pay_sats, dest, change, uses_unified(coin_name), guess)
            if fee_rate:
                fee = payment_fee(coin_name, built["raw"], fee_rate)
                built = build_payment(utxos, pay_sats, dest, change, uses_unified(coin_name), fee)
                again = payment_fee(coin_name, built["raw"], fee_rate)
                if again != fee:
                    built = build_payment(utxos, pay_sats, dest, change, uses_unified(coin_name), again)
        except (BackendError, LightConfigError, ValueError):
            return
        try:
            program = bytes.fromhex(change_spk)[2:]
            script_code = b"\x76\xa9\x14" + program + b"\x88\xac"
            rows = [
                {"address": address, "value": item["value"], "txid": item["txid"], "vout": item["vout"]}
                for item in built["sighashes"]
            ]
            digests, sighash_type = wallet_sighashes(coin_name, built["raw"], script_code, rows)
            for item, digest in zip(built["sighashes"], digests):
                item["sighash"] = digest.hex()
                item["type"] = sighash_type
        except (LightConfigError, ValueError):
            return
        prompt = {
            "id": secrets.token_hex(8),
            "swap_id": swap_id,
            "coin": coin_name,
            "purpose": "lock",
            "amount": str(swap.get("amount") or ""),
            "address": (swap.get("recovery") or {}).get("address") or "unknown",
            "locktime": 0,
            "tx": built["raw"],
            "sighashes": built["sighashes"],
        }
        with self._lock:
            swap["our_lock_raw"] = built["raw"]
            swap["our_lock_prompt"] = prompt["id"]
            swap["our_lock_hold"] = True
            swap["shared_pub"] = shared.hex()
            recovery = swap.setdefault("recovery", {})
            recovery["tx"] = built["raw"]
            recovery["our_pubkey"] = our_pk
            recovery["shared_pub"] = shared.hex()
            user_row = self.users.get(owner)
            if user_row is not None:
                user_row.setdefault("pending", {})[prompt["id"]] = prompt
            for signer in self.signers.values():
                if signer.owner == owner and signer.pending is not user_row.get("pending"):
                    signer.pending[prompt["id"]] = prompt
            swap["detail"] = "Our payment to the shared key is ready. It is not broadcast."
            _remember_refund_spend(swap)
            if not swap.get("refund_spend_raw"):
                swap["refund_error"] = "The return of our coins could not be prepared."
            self.persist_user(owner)

    def watch_refund_open(self, owner, swap_id):
        """When the maker publishes the refund spend, ask the extension to sign our return."""
        with self._lock:
            user = self.users.get(owner) or {}
            swap = (user.get("swaps") or {}).get(swap_id)
            if not swap or swap.get("refund_prompt") or not swap.get("refund_spend_raw"):
                return
            txid = str(swap.get("their_refund_spend_txid") or "")
            coin_name = str(swap.get("receive_coin") or "xbt")
            coin = self.config["coins"].get(coin_name)
        if not _TXID.fullmatch(txid):
            return
        try:
            if self.network is not None:
                found = self.network("raw", coin_name, txid)
            elif coin is not None:
                found = raw_tx(coin, txid)
            else:
                return
        except (BackendError, LightConfigError):
            return
        if not isinstance(found, str):
            return
        try:
            opened = witness_item(found, 2)
        except LightConfigError:
            return
        if not opened or opened[:1] != b"\x30":
            return
        prompt = refund_prompt(swap, opened.hex())
        if prompt is None:
            return
        with self._lock:
            if swap.get("refund_prompt"):
                return
            swap["refund_prompt"] = prompt["id"]
            swap["detail"] = "Their refund is on the network. Approve the return of our coins in the extension."
            for signer in self.signers.values():
                if signer.owner == owner:
                    signer.pending[prompt["id"]] = prompt
                    self.persist(signer)
                    return
            self.persist_user(owner)


def check_request(req):
    if not isinstance(req, dict):
        raise LightConfigError("request must be an object")
    purpose = req.get("purpose")
    if purpose not in _PURPOSES:
        raise LightConfigError("purpose must be bid, lock, refund, or claim")
    for key in ("coin", "amount", "address"):
        if not isinstance(req.get(key), str) or not req[key]:
            raise LightConfigError(f"{key} is required")
    locktime = req.get("locktime")
    if not isinstance(locktime, int) or locktime < 0:
        raise LightConfigError("locktime is required")
    if purpose == "claim":
        other = req.get("counterparty_lock")
        if not isinstance(other, dict) or not _TXID.fullmatch(str(other.get("txid", ""))):
            raise LightConfigError("a claim needs the other side's lock")
        raw = other.get("raw")
        if not isinstance(raw, str) or len(raw) < 20:
            raise LightConfigError("a claim needs the other side's lock")
    allowed = {"id", "coin", "purpose", "amount", "address", "locktime", "counterparty_lock", "swap_id", "tx", "sighashes"}
    extra = set(req) - allowed
    if extra:
        raise LightConfigError("request has a field the signer does not show")


def _read_json(handler):
    raw = getattr(handler, "_raw_body", None)
    if raw is None:
        length = int(handler.headers.get("Content-Length", "0"))
        if length < 0 or length > _MAX_BODY:
            raise LightConfigError("body is the wrong size")
        raw = handler.rfile.read(length)
    try:
        return json.loads(raw.decode("utf-8")) if raw else {}
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise LightConfigError("body is not JSON") from exc


def _wallet_signature(pub_hex, sig_hex, challenge):
    """True when the wallet signed the challenge the server gave this channel."""
    pub_hex = str(pub_hex or "").strip().lower()
    sig_hex = str(sig_hex or "").strip().lower()
    if len(pub_hex) != 66 or len(sig_hex) != 128 or not isinstance(challenge, str) or len(challenge) != 64:
        return False
    try:
        digest = hashlib.sha256(b"riptide wallet\n" + bytes.fromhex(challenge)).digest()
        return verify_compact(bytes.fromhex(pub_hex), digest, bytes.fromhex(sig_hex))
    except ValueError:
        return False


def _ticket_decision(state, code, channel_hex):
    """Call with the state lock held.

    A fresh ticket or the admin code returns "new". The same extension
    pairing again with that ticket returns its signer id. Anything else
    returns "expired" or "used".
    """
    expected = state.pair_code
    if isinstance(code, str) and expected and len(code) == len(expected) and secrets.compare_digest(code, expected):
        return "new"
    if not isinstance(code, str):
        return "expired"
    ticket = state.tickets.get(code)
    if not isinstance(ticket, dict) or ticket.get("expiry", 0) < time.time():
        state.tickets.pop(code, None)
        return "expired"
    signer_id = ticket.get("signer_id") or ""
    if not signer_id:
        return "new"
    if ticket.get("channel") != channel_hex:
        return "used"
    if signer_id not in state.signers:
        return "new"
    return signer_id


def _loopback(handler):
    return handler.client_address[0] in ("127.0.0.1", "::1")


def make_handler(state: LightState):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            return

        def _send(self, status, body, content_type="application/json"):
            data = body if isinstance(body, bytes) else json.dumps(body).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def _error(self, status, text):
            self._send(status, {"error": text})

        def do_GET(self):
            if self.path == "/v1/info":
                self._send(200, state.info())
                return
            if self.path == "/v1/chains":
                status = {}
                for name, coin in state.config["coins"].items():
                    try:
                        status[name] = bool(chain_up(coin, opener=state.opener))
                    except Exception:
                        status[name] = False
                self._send(200, status)
                return
            self._error(404, "not found")

        def do_POST(self):
            # Read the whole body before any reply. An error that skips the
            # body leaves those bytes on the keep-alive connection, and the
            # next request is parsed as garbage.
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                length = -1
            if length < 0 or length > _MAX_BODY:
                self.close_connection = True
                self._error(400, "body is the wrong size")
                return
            try:
                self._raw_body = self.rfile.read(length) if length else b""
            except OSError:
                self.close_connection = True
                self._error(400, "body was not read")
                return
            try:
                if self.path == "/v1/pair":
                    self._pair()
                elif self.path == "/v1/challenge":
                    self._challenge()
                elif self.path == "/v1/ticket":
                    self._ticket()
                elif self.path == "/v1/balance":
                    self._balance()
                elif self.path == "/v1/box":
                    self._box()
                elif self.path == "/v1/ask":
                    self._ask()
                else:
                    self._error(404, "not found")
            except LightConfigError as exc:
                self.close_connection = True
                self._error(400, str(exc))
            except (BackendError, RelayError, ValueError) as exc:
                self.close_connection = True
                self._error(400, str(exc))

        def _pair(self):
            body = _read_json(self)
            code = body.get("code") if isinstance(body, dict) else None
            try:
                peer = bytes.fromhex(body.get("channel_public", "") if isinstance(body, dict) else "")
                approval = bytes.fromhex(body.get("approval_public", "") if isinstance(body, dict) else "")
            except ValueError as exc:
                raise LightConfigError("pairing keys are not hex") from exc
            channel_hex = peer.hex()
            with state._lock:
                decision = _ticket_decision(state, code, channel_hex)
                if decision == "expired":
                    self._error(403, "This pairing code expired. Click Connect signer again.")
                    return
                if decision == "used":
                    self._error(403, "This pairing code was already used. Click Connect signer again.")
                    return
                if decision == "new":
                    if len(peer) != 32 or len(approval) != 32:
                        raise LightConfigError("pairing keys are not hex")
                    signer = Signer()
                    signer.channel.pair(peer, approval)
                    signer_id = secrets.token_hex(8)
                    state.bind(channel_hex, signer)
                    signer.challenge = secrets.token_hex(32)
                    state.signers[signer_id] = signer
                    ticket = state.tickets.get(code)
                    if isinstance(ticket, dict):
                        ticket["channel"] = channel_hex
                        ticket["signer_id"] = signer_id
                else:
                    signer_id = decision
                    signer = state.signers[signer_id]
                    state.bind(channel_hex, signer)
                    if not signer.challenge:
                        signer.challenge = secrets.token_hex(32)
                state.save_sessions()
            body = {
                "signer_id": signer_id,
                "channel_public": signer.channel.public.hex(),
                "challenge": signer.challenge,
                "wallets": False,
                "amm": False,
            }
            pairs = state._public_pairs()
            if pairs is not None:
                body["pairs"] = pairs
            self._send(200, body)

        def _challenge(self):
            body = _read_json(self)
            code = body.get("code") if isinstance(body, dict) else ""
            with state._lock:
                ticket = state.tickets.get(code) if isinstance(code, str) else None
                if not isinstance(ticket, dict) or ticket.get("expiry", 0) < time.time():
                    self._error(403, "This pairing code expired. Click Connect signer again.")
                    return
                challenge = ticket.get("challenge") or ""
            self._send(200, {"challenge": challenge})

        def _ticket(self):
            code = secrets.token_hex(8)
            challenge = secrets.token_hex(32)
            with state._lock:
                state.tickets[code] = {
                    "expiry": time.time() + 600,
                    "channel": "",
                    "signer_id": "",
                    "challenge": challenge,
                }
            self._send(200, {"code": code, "expires_in": 600, "challenge": challenge})

        def _balance(self):
            body = _read_json(self)
            ticker = body.get("coin") if isinstance(body, dict) else None
            address = body.get("address") if isinstance(body, dict) else None
            scripthash = body.get("scripthash") if isinstance(body, dict) else None
            if not isinstance(ticker, str) or not isinstance(address, str):
                raise LightConfigError("balance needs a coin and an address")
            coin = coin_or_raise(state.config, ticker)
            parts = address_balance(coin, ticker, address, scripthash, opener=state.opener)
            self._send(200, {"coin": ticker, "address": address, **parts})

        def _ask(self):
            if not _loopback(self):
                self._error(403, "ask is only accepted from this machine")
                return
            req = _read_json(self)
            if isinstance(req, dict):
                req.pop("id", None)
            check_request(req)
            coin_or_raise(state.config, req["coin"])
            req = dict(req)
            req["id"] = secrets.token_hex(16)
            with state._lock:
                if not state.signers:
                    raise LightConfigError("no signer is paired")
                signer = next(reversed(state.signers.values()))
                signer.pending[req["id"]] = req
            self._send(200, {"id": req["id"]})

        def _signer(self):
            signer_id = self.headers.get("X-Signer", "")
            with state._lock:
                signer = state.signers.get(signer_id)
            if signer is None:
                raise LightConfigError("unknown signer")
            return signer

        def _box(self):
            signer = self._signer()
            try:
                message = signer.channel.open(self._raw_body)
            except ValueError as exc:
                self._error(400, str(exc))
                return
            if not isinstance(message, dict):
                self._error(400, "message must be an object")
                return
            reply = self._dispatch(signer, message)
            self._send(200, signer.channel.seal(reply), "application/octet-stream")

        def _dispatch(self, signer, message):
            op = message.get("op")
            if op == "wallet":
                pub = str(message.get("message_public") or "").strip().lower()
                proof = str(message.get("message_proof") or "").strip().lower()
                with state._lock:
                    if not _wallet_signature(pub, proof, signer.challenge):
                        return {"ok": False, "error": "The wallet proof does not verify."}
                    owner = state.wallet_owner(pub)
                    if owner and owner != signer.owner:
                        previous = state.users.get(signer.owner)
                        if previous is not None:
                            previous["online"] = False
                        state.bind(owner, signer)
                    signer.wallet = pub
                    signer.challenge = ""
                    state.persist(signer)
                    state.save_sessions()
                return {"ok": True, "wallet": signer.wallet}
            if op == "next":
                with state._lock:
                    item = next(iter(signer.pending.values()), None)
                return {"ok": True, "request": item}
            if op == "status":
                with state._lock:
                    rows = []
                    for swap in signer.swaps.values():
                        queued = signer.outbox.get(swap["id"]) or []
                        forwarded = signer.sent.get(swap["id"]) or []
                        rows.append(public_swap(swap, len(queued), forwarded))
                    approval = signer.approval
                    to_seal = []
                    for swap in signer.swaps.values():
                        if swap.get("reply_plain") and not swap.get("reply_event") and swap.get("maker_pk"):
                            to_seal.append({
                                "swap_id": swap["id"],
                                "reply_plain": swap["reply_plain"],
                                "maker_pk": swap["maker_pk"],
                            })
                body = {
                    "ok": True,
                    "swaps": rows,
                    "approval": approval,
                    "connection": signer.owner,
                    "to_seal": to_seal,
                }
                pairs = state._public_pairs()
                if pairs is not None:
                    body["pairs"] = pairs
                return body
            if op == "set_approval":
                mode = message.get("mode")
                if mode not in ("auto", "manual"):
                    raise LightConfigError("approval must be auto or manual")
                with state._lock:
                    signer.approval = mode
                    state.save_sessions()
                return {"ok": True, "approval": mode}
            if op == "open_swap":
                return self._open_swap(signer, message)
            if op == "decision":
                return self._decision(signer, message)
            if op == "verify":
                return self._verify(message)
            if op == "sealed-bid":
                return self._sealed_bid(signer, message)
            if op == "seal-report":
                swap_id = message.get("swap_id") if isinstance(message, dict) else ""
                note = message.get("error") if isinstance(message, dict) else ""
                note = str(note or "")[:180]
                with state._lock:
                    swap = signer.swaps.get(swap_id) if isinstance(swap_id, str) else None
                    if swap is not None and not swap.get("reply_event"):
                        swap["detail"] = note or "The reply could not be sent."
                        state.persist(signer)
                return {"ok": True}
            if op == "events":
                return self._events(signer)
            if op == "opened":
                return self._opened(signer, message)
            if op == "relay":
                return self._relay(signer, message)
            if op == "disconnect":
                with state._lock:
                    state.disconnect(signer)
                return {"ok": True}
            raise LightConfigError("unknown op")

        def _open_swap(self, signer, message):
            offer = message.get("offer") if isinstance(message, dict) else None
            swap = open_swap(offer)
            pay_coin = str((offer or {}).get("pay_coin") or swap["coin"]).lower()
            swap["pay_coin"] = pay_coin
            swap["receive_coin"] = receive_leg(pay_coin, (offer or {}).get("receive_coin") or swap.get("coin"))
            pay_amount = str((offer or {}).get("pay_amount") or swap["amount"])
            address = str((offer or {}).get("address") or "")
            scripthash = str((offer or {}).get("scripthash") or "")
            if address and scripthash and pay_coin in state.config["coins"]:
                bal = address_balance(coin_or_raise(state.config, pay_coin), pay_coin, address, scripthash)
                try:
                    needed = float(pay_amount)
                except ValueError as exc:
                    raise LightConfigError("pay amount is not a number") from exc
                if bal["spendable"] + 1e-12 < needed:
                    raise LightConfigError("the wallet does not have enough spendable coins for this lock")
                swap["detail"] = (
                    "Lock approval is with the extension. Spendable "
                    + format(bal["spendable"], ".8f")
                    + ". The unsigned lock transaction waits on the other side's key."
                )
            else:
                swap["detail"] = "The extension did not send a wallet address, so the lock was not prepared."
            prompt = {
                "id": secrets.token_hex(8),
                "swap_id": swap["id"],
                "coin": pay_coin,
                "purpose": "lock",
                "amount": pay_amount,
                "address": address or "unknown",
                "locktime": 0,
            }
            maker = str((offer or {}).get("maker") or "")
            proof = str((offer or {}).get("bid_proof") or "")
            spend_pub = str((offer or {}).get("bid_pub") or "")
            pkaf = str((offer or {}).get("pkaf") or "")
            offer_hex = str((offer or {}).get("id") or "").lower()
            if len(spend_pub) == 66:
                swap["spend_pub"] = spend_pub
            if len(pkaf) == 66:
                swap["pkaf"] = pkaf
            if isinstance((offer or {}).get("lock_time_2"), int) and offer["lock_time_2"] > 0:
                swap["lock_time_2"] = offer["lock_time_2"]
            if isinstance((offer or {}).get("lock_time_1"), int) and offer["lock_time_1"] > 0:
                swap["lock_time_1"] = offer["lock_time_1"]
            if isinstance((offer or {}).get("a_fee_rate"), int) and offer["a_fee_rate"] > 0:
                swap["a_fee_rate"] = offer["a_fee_rate"]
            if isinstance((offer or {}).get("b_fee_rate"), int) and offer["b_fee_rate"] > 0:
                swap["b_fee_rate"] = offer["b_fee_rate"]
            if maker and len(proof) == 128 and len(spend_pub) == 66 and len(pkaf) == 66 and len(offer_hex) == 56:
                try:
                    proved = verify_key_proof(
                        bytes.fromhex(spend_pub) + bytes.fromhex(proof),
                        "proof kbsf owned for swap",
                        bytes.fromhex(offer_hex),
                    )
                except ValueError:
                    proved = False
                try:
                    same_maker = particl_address(bytes.fromhex(str((offer or {}).get("maker_pk") or ""))) == maker
                except (LightConfigError, ValueError):
                    same_maker = False
                if not proved:
                    swap["detail"] = "The spend-key proof does not verify. The bid was not built."
                    swap["state"] = "failed"
                    prompt = None
                elif not same_maker:
                    swap["detail"] = "The maker address does not match the maker key. The bid was not built."
                    swap["state"] = "failed"
                    prompt = None
                else:
                    try:
                        recv_sats = int((offer or {}).get("recv_sats") or 0)
                        pay_sats = int((offer or {}).get("pay_sats") or 0)
                        offer_recv = (offer or {}).get("from_units")
                        offer_pay = (offer or {}).get("to_units")
                        if isinstance(offer_recv, int) and isinstance(offer_pay, int):
                            amounts_for_offer(
                                recv_sats,
                                pay_sats,
                                offer_recv,
                                offer_pay,
                                bool((offer or {}).get("negotiable")),
                                int((offer or {}).get("min_units") or 0),
                            )
                        swap["recv_sats"] = recv_sats
                        swap["bid_plain"] = bid_payload(
                            bytes.fromhex(offer_hex),
                            recv_sats,
                            pay_sats,
                            bytes.fromhex(pkaf),
                            bytes.fromhex(spend_pub),
                            bytes.fromhex(proof),
                            p2wpkh(bytes.fromhex(pkaf))[2:],
                            str((offer or {}).get("nets") or "nostr"),
                        ).hex()
                        swap["detail"] = "The bid is saved. It is not sealed or published yet."
                    except (LightConfigError, ValueError):
                        swap["detail"] = "The bid proof arrived, but the bid body was not built."
                        swap["state"] = "failed"
                        prompt = None
            else:
                swap["detail"] = "The spend-key proof did not arrive. The bid was not sent."
                swap["state"] = "failed"
                prompt = None
            our_pk = str((offer or {}).get("our_pubkey") or "")
            their_pk = str((offer or {}).get("their_pubkey") or "")
            change_spk = str((offer or {}).get("spk") or "")
            if our_pk:
                swap["our_pubkey"] = our_pk
            if change_spk:
                swap["spk"] = change_spk
            if scripthash:
                swap["scripthash"] = scripthash
            try:
                swap["pay_sats"] = int((offer or {}).get("pay_sats") or 0)
            except (TypeError, ValueError):
                swap["pay_sats"] = 0
            swap["recovery"] = {
                "address": address,
                "pay_coin": pay_coin,
                "pay_amount": pay_amount,
                "our_pubkey": our_pk,
                "their_pubkey": their_pk,
                "sighash": f"{type_byte(pay_coin):02x}",
                "coin_key_path": "m/44'/44'/0'/44445555'/1'/" + str(coin_id(pay_coin)) + "/1",
                "address_path": "m/84'/2'/0'/0" if pay_coin == "ltc" else "m/84'/0'/0'/0",
                "note": "Our payment is built after the maker accepts and their lock confirms. It pays the shared key.",
            }
            if not site_trades(state.config.get("pairs"), pay_coin, swap["receive_coin"]):
                swap["bid_plain"] = ""
                swap["detail"] = "This site does not trade that pair."
                prompt = None
            elif not pair_ready(pay_coin, swap["receive_coin"]):
                swap["bid_plain"] = ""
                swap["detail"] = not_ready(pay_coin, swap["receive_coin"])
                prompt = None
            elif prompt is not None:
                check_request(prompt)
            with state._lock:
                if prompt is not None:
                    signer.pending[prompt["id"]] = prompt
                signer.swaps[swap["id"]] = swap
                try:
                    state.persist(signer)
                except (OSError, LightConfigError):
                    if prompt is not None:
                        signer.pending.pop(prompt["id"], None)
                    signer.swaps.pop(swap["id"], None)
                    raise
                if not state.durable(signer, swap["id"]) and state.store is not None:
                    if prompt is not None:
                        signer.pending.pop(prompt["id"], None)
                    signer.swaps.pop(swap["id"], None)
                    raise LightConfigError("the swap record was not saved")
            return {
                "ok": True,
                "swap": public_swap(swap),
                "lock_id": prompt["id"] if prompt is not None else "",
                "bid_plain": swap.get("bid_plain") or "",
                "maker_pk": str((offer or {}).get("maker_pk") or ""),
            }

        def _decision(self, signer, message):
            ident = message.get("id")
            sig_hex = message.get("signature")
            with state._lock:
                req = signer.pending.get(ident)
            if req is None:
                raise LightConfigError("that request is not waiting")
            try:
                signature = bytes.fromhex(sig_hex)
            except (TypeError, ValueError) as exc:
                raise LightConfigError("signature is not hex") from exc
            if not signer.channel.approval_valid(req, signature):
                raise LightConfigError("approval signature does not match the request")
            with state._lock:
                tracked = signer.swaps.get(req.get("swap_id"))
                previous = None
                if tracked is not None:
                    previous = (
                        tracked.get("state"),
                        tracked.get("detail"),
                        tracked.get("chain_sigs"),
                    )
                signer.pending.pop(ident, None)
                signer.approved[ident] = sig_hex
                try:
                    if tracked and (tracked["state"] == "pending" or req.get("purpose") in ("claim", "refund", "lock")):
                        if tracked["state"] == "pending":
                            tracked["state"] = "approved"
                        sigs = message.get("chain_sigs")
                        adaptor_ct = message.get("adaptor_ct")
                        if isinstance(adaptor_ct, str) and len(adaptor_ct) == 392:
                            tracked["adaptor_ct"] = adaptor_ct
                        opened_sig = message.get("adaptor_sig")
                        chain_sig = _first_chain_sig(sigs)
                        if req.get("purpose") == "claim" and isinstance(opened_sig, str) and opened_sig.startswith("30"):
                            _save_claim(tracked, opened_sig, chain_sig)
                        elif req.get("purpose") == "refund" and isinstance(message.get("shared_sig"), str):
                            _save_refund_spend(tracked, message.get("shared_sig"))
                        elif isinstance(req.get("adaptor"), dict) and chain_sig and tracked.get("adaptor_ct"):
                            _save_reply(tracked, chain_sig)
                        if isinstance(sigs, list) and sigs and req.get("purpose") != "claim" and not isinstance(req.get("adaptor"), dict):
                            tracked["chain_sigs"] = sigs
                            recovery = tracked.get("recovery") or {}
                            if recovery.get("tx") and recovery.get("our_pubkey"):
                                signed, txid = assemble_signed_tx(recovery["tx"], recovery["our_pubkey"], sigs)
                                tracked["signed_tx"] = signed
                                tracked["txid"] = txid
                                _remember_refund_spend(tracked)
                                tracked["detail"] = "The payment is signed and saved. It is not broadcast."
                            elif not tracked.get("reply_plain") and not tracked.get("claim_tx") and not tracked.get("refund_spend_signed"):
                                tracked["detail"] = "Approved. The server has this trade."
                        elif not tracked.get("reply_plain") and not tracked.get("claim_tx") and not tracked.get("refund_spend_signed"):
                            tracked["detail"] = "Approved. The server has this trade."
                    state.persist(signer)
                except (OSError, LightConfigError):
                    signer.approved.pop(ident, None)
                    signer.pending[ident] = req
                    if tracked is not None and previous is not None:
                        tracked["state"], tracked["detail"], old_sigs = previous
                        tracked.pop("signed_tx", None)
                        tracked.pop("txid", None)
                        if old_sigs is None:
                            tracked.pop("chain_sigs", None)
                        else:
                            tracked["chain_sigs"] = old_sigs
                    raise
            reply_plain = tracked.get("reply_plain") if tracked else ""
            return {
                "ok": True,
                "id": ident,
                "reply_plain": reply_plain or "",
                "maker_pk": (tracked or {}).get("maker_pk") or "",
                "swap_id": (tracked or {}).get("id") or "",
            }

        def _followup(self, signer, payload, message):
            try:
                fields = read_followup(payload)
            except Exception:
                return {"ok": True, "accepted": False}
            with state._lock:
                target = _swap_for_bid(signer.swaps, fields.get("bid_msg_id") or b"")
                if target is None or not target.get("their_lock_ok") or not _from_maker(target, message):
                    return {"ok": True, "accepted": False}
                if fields["kind"] == "spend" and fields.get("a_lock_spend_tx"):
                    target["spend_tx"] = fields["a_lock_spend_tx"].hex()
                    kal = fields.get("kal_sig") or b""
                    target["kal_sig"] = kal.hex() if len(kal) == 97 else ""
                if fields["kind"] == "release" and fields.get("esig"):
                    target["release_esig"] = fields["esig"].hex()
                if target.get("spend_tx") and target.get("release_esig") and not target.get("claim_prompt"):
                    prompt = _claim_prompt(target)
                    if prompt:
                        signer.pending[prompt["id"]] = prompt
                        target["claim_prompt"] = prompt["id"]
                        target["detail"] = "The release is in. Approve the claim in the extension."
                    elif target.get("claim_error"):
                        target["detail"] = target["claim_error"]
                state.persist(signer)
            return {"ok": True, "accepted": True, "swap_id": target["id"]}

        def _verify(self, message):
            ticker = message.get("coin")
            txid = message.get("txid")
            if not isinstance(ticker, str) or not isinstance(txid, str) or not _TXID.fullmatch(txid):
                raise LightConfigError("verify needs a coin and a txid")
            coin = coin_or_raise(state.config, ticker)
            found = lookup_tx(coin, txid, opener=state.opener)
            return {"ok": True, "coin": ticker, "txid": txid, **found}

        def _sealed_bid(self, signer, message):
            swap_id = message.get("swap_id") if isinstance(message, dict) else None
            event = check_event(message.get("event") if isinstance(message, dict) else None)
            published = state.note_sealed(signer, swap_id, event, message.get("plain_sha256") or "")
            return {"ok": True, "published": published, "swap_id": swap_id}

        def _events(self, signer):
            with state._lock:
                batch = state.inbox.take(signer.owner, 20)
            return {"ok": True, "events": batch}

        def _opened(self, signer, message):
            raw = message.get("payload") if isinstance(message, dict) else ""
            try:
                payload = bytes.fromhex(raw)
            except ValueError:
                return {"ok": True, "accepted": False}
            if payload and payload[0] in (9, 10):
                return self._followup(signer, payload, message)
            try:
                fields = read_accept(payload)
            except Exception:
                return {"ok": True, "accepted": False}
            with state._lock:
                target = _swap_for_bid(signer.swaps, fields.get("bid_msg_id") or b"", need_open=True)
                if target is None:
                    return {"ok": True, "accepted": False}
                if not _from_maker(target, message):
                    target["their_lock_ok"] = False
                    target["detail"] = "The accept is not from the maker. It was refused."
                    state.persist(signer)
                    return {"ok": True, "accepted": False, "swap_id": target["id"]}
                try:
                    their_view = pubkey_from_scalar(fields.get("kbvl") or b"")
                except LightConfigError:
                    target["their_lock_ok"] = False
                    target["detail"] = "Their view-key share is not a key. The accept was refused."
                    state.persist(signer)
                    return {"ok": True, "accepted": False, "swap_id": target["id"]}
                ours = _ours_view_pub(message, target.get("id"))
                if ours and ours == their_view:
                    target["their_lock_ok"] = False
                    target["detail"] = "Their view key matches ours. The accept was refused."
                    state.persist(signer)
                    return {"ok": True, "accepted": False, "swap_id": target["id"]}
                recovery = target.setdefault("recovery", {})
                recovery["their_pubkey"] = fields["pkal"].hex()
                if not target.get("bid_msg_id"):
                    target["bid_msg_id"] = fields["bid_msg_id"].hex()
                lock_raw = fields.get("a_lock_tx") or b""
                script = fields.get("a_lock_tx_script") or b""
                if script:
                    target["their_lock_script"] = script.hex()
                refund_tx = fields.get("a_lock_refund_tx") or b""
                leader_sig = fields.get("al_lock_refund_tx_sig") or b""
                if refund_tx:
                    target["their_refund_tx"] = refund_tx.hex()
                if leader_sig:
                    target["leader_refund_sig"] = leader_sig.hex()
                refund_script_bytes = fields.get("a_lock_refund_tx_script") or b""
                if refund_script_bytes:
                    target["their_refund_script"] = refund_script_bytes.hex()
                leader_spend = fields.get("kbsl_dleag") or b""
                if len(leader_spend) >= 33:
                    target["their_spend_pub"] = leader_spend[:33].hex()
                refund_spend = fields.get("a_lock_refund_spend_tx") or b""
                if refund_spend:
                    target["their_refund_spend_tx"] = refund_spend.hex()
                    try:
                        target["their_refund_spend_txid"] = txid_of(refund_spend.hex())
                    except LightConfigError:
                        target["their_refund_spend_txid"] = ""
                if lock_raw:
                    target["their_lock_tx"] = lock_raw.hex()
                    try:
                        target["their_lock_txid"] = txid_of(lock_raw.hex())
                    except LightConfigError:
                        target["their_lock_txid"] = ""
                coin = str(target.get("receive_coin") or "xbt")
                try:
                    pkaf = bytes.fromhex(target.get("pkaf") or "")
                    amount = int(target.get("recv_sats") or 0)
                    if len(pkaf) == 33 and fields["pkal"] == pkaf:
                        raise LightConfigError("their lock key matches ours")
                    spend_hex = target.get("spend_pub") or ""
                    if (
                        len(leader_spend) >= 33
                        and len(spend_hex) == 66
                        and leader_spend[:33] == bytes.fromhex(spend_hex)
                    ):
                        raise LightConfigError("their spend key matches ours")
                    if not verify_key_proof(leader_spend, "proof kbsl owned for swap", fields["bid_msg_id"]):
                        raise LightConfigError("their spend-key proof does not verify")
                    target["their_lock_vout"] = check_accept(
                        coin,
                        lock_raw,
                        script,
                        refund_tx,
                        fields.get("a_lock_refund_tx_script") or b"",
                        refund_spend,
                        fields["pkal"],
                        pkaf,
                        leader_sig,
                        amount,
                        int(target.get("a_fee_rate") or 0),
                        int(target.get("lock_time_1") or 0),
                        int(target.get("lock_time_2") or 0),
                    )
                    target["refund_csv"] = int(target.get("lock_time_2") or 0)
                except (LightConfigError, ValueError) as exc:
                    target["their_lock_ok"] = False
                    target["detail"] = str(exc) or "Their lock was refused."
                    state.persist(signer)
                    return {"ok": True, "accepted": False, "swap_id": target["id"]}
                target["their_lock_ok"] = True
                target["detail"] = "The maker accepted. Sign the reply in the extension."
                prompt = _reply_prompt(target, fields, coin)
                if prompt:
                    signer.pending[prompt["id"]] = prompt
                    target["reply_id"] = prompt["id"]
                    adaptor = prompt.get("adaptor") or {}
                    target["adaptor_msg"] = adaptor.get("msg") or ""
                    target["adaptor_enc_pub"] = adaptor.get("encrypt_pub") or ""
                state.persist(signer)
            return {"ok": True, "accepted": True, "swap_id": target["id"]}

        def _relay(self, signer, message):
            swap_id = message.get("swap_id") if isinstance(message, dict) else None
            if not isinstance(swap_id, str) or not swap_id:
                raise LightConfigError("relay needs the trade id")
            event = check_event(message.get("event"))
            with state._lock:
                state.enqueue(signer, swap_id, event)
            result = state.flush_outbox(signer.owner)
            result["ok"] = True
            result["swap_id"] = swap_id
            return result

    return Handler


def _walk_loop(state: LightState):
    while not state._stop.wait(2):
        try:
            state.walk_once()
        except Exception:
            continue


def _first_chain_sig(sigs):
    if not isinstance(sigs, list) or not sigs or not isinstance(sigs[0], dict):
        return b""
    try:
        return bytes.fromhex(sigs[0].get("sig") or "")
    except ValueError:
        return b""


def _with_sighash(sig, coin):
    if sig and sig[-1:] not in (b"\x01", b"\x21"):
        return sig + bytes((type_byte(coin),))
    return sig


def _save_claim(tracked, opened_sig, ours):
    """Witness for their lock spend. Saved only. The recovered key is not involved."""
    tracked["adaptor_sig"] = opened_sig
    try:
        leader = bytes.fromhex(opened_sig)
        script = bytes.fromhex(tracked.get("their_lock_script") or "")
    except ValueError:
        return
    spend = tracked.get("spend_tx") or ""
    coin = str(tracked.get("receive_coin") or "xbt")
    leader = _with_sighash(leader, coin)
    if ours and script and spend and leader:
        tracked["claim_tx"] = add_witness(spend, [b"", leader, ours, script])
        tracked["detail"] = "The claim is signed and saved. It is not broadcast yet."


def _remember_refund_spend(tracked):
    """The unsigned transaction that pays our shared output back to us."""
    shared = tracked.get("shared_pub") or ""
    unsigned = tracked.get("our_lock_raw") or ""
    change = tracked.get("spk") or ""
    try:
        value = int(tracked.get("pay_sats") or 0)
    except (TypeError, ValueError):
        return
    if len(shared) != 66 or not unsigned or not change or value <= 0:
        return
    try:
        built = build_shared_spend(
            txid_of(unsigned),
            0,
            value,
            bytes.fromhex(shared),
            bytes.fromhex(change),
            uses_unified(str(tracked.get("pay_coin") or "")),
        )
        script_code = b"\x76\xa9\x14" + p2wpkh(bytes.fromhex(shared))[2:] + b"\x88\xac"
        digests, sighash_type = wallet_sighashes(
            str(tracked.get("pay_coin") or ""),
            built["raw"],
            script_code,
            [{"pubkey": shared, "value": value, "vout": 0}],
        )
        built["sighash"] = digests[0].hex()
        built["type"] = sighash_type
    except (LightConfigError, ValueError):
        return
    tracked["refund_spend_raw"] = built["raw"]
    tracked["refund_sighash"] = built["sighash"]
    tracked["refund_sighash_type"] = built["type"]


def _save_refund_spend(tracked, shared_sig):
    raw = tracked.get("refund_spend_raw") or ""
    pub = tracked.get("shared_pub") or ""
    if not raw or len(pub) != 66 or not isinstance(shared_sig, str) or not shared_sig.startswith("30"):
        return
    signed, txid = assemble_signed_tx(raw, pub, [{"index": 0, "sig": shared_sig}])
    tracked["refund_spend_signed"] = signed
    tracked["refund_spend_txid"] = txid
    tracked["detail"] = "The refund back to our address is signed and saved. It is not broadcast."


def refund_prompt(swap, opened_sig):
    """Ask the extension to recover the leader key and sign our refund. The key stays there."""
    if not isinstance(opened_sig, str) or not opened_sig.startswith("30"):
        return None
    if not swap.get("refund_spend_raw") or len(str(swap.get("adaptor_ct") or "")) != 392:
        return None
    return {
        "id": secrets.token_hex(8),
        "swap_id": swap["id"],
        "coin": str(swap.get("pay_coin") or "btc"),
        "purpose": "refund",
        "amount": str(swap.get("amount") or "0"),
        "address": (swap.get("recovery") or {}).get("address") or "unknown",
        "locktime": 0,
        "shared_spend": {
            "coin": str(swap.get("pay_coin") or "btc"),
            "encrypt_pub": swap.get("adaptor_enc_pub") or swap.get("their_spend_pub") or "",
            "ct": swap.get("adaptor_ct") or "",
            "opened": opened_sig,
            "sighash": swap.get("refund_sighash") or "",
            "type": int(swap.get("refund_sighash_type") or 1),
        },
    }


def _from_maker(swap, message):
    """Connor requires the accept and the later messages to come from the offer address."""
    maker = str((swap or {}).get("maker") or "")
    if not maker:
        return True
    raw = message.get("from_pub") if isinstance(message, dict) else ""
    if not isinstance(raw, str) or len(raw) != 66:
        return False
    try:
        return particl_address(bytes.fromhex(raw)) == maker
    except (LightConfigError, ValueError):
        return False


def _swap_for_bid(swaps, bid_id, need_open=False):
    """The trade a message names. A saved message id is not guessed past."""
    if not isinstance(bid_id, (bytes, bytearray)) or len(bid_id) != 28:
        return None
    want = bytes(bid_id).hex()
    recorded = False
    fallback = None
    for swap in swaps.values():
        if not isinstance(swap, dict):
            continue
        taken = bool((swap.get("recovery") or {}).get("their_pubkey"))
        stored = str(swap.get("bid_msg_id") or "")
        if stored:
            recorded = True
            if stored == want and not (need_open and taken):
                return swap
        elif fallback is None and swap.get("sealed_event") and not (need_open and taken):
            fallback = swap
    if recorded:
        return None
    return fallback


def _ours_view_pub(message, swap_id):
    """The extension's view pubkey for this trade. The scalar stays in the extension."""
    pubs = message.get("view_pubs") if isinstance(message, dict) else None
    if not isinstance(pubs, dict) or not isinstance(swap_id, str):
        return b""
    raw = pubs.get(swap_id)
    if not isinstance(raw, str) or len(raw) != 66:
        return b""
    try:
        pub = bytes.fromhex(raw)
    except ValueError:
        return b""
    if len(pub) != 33 or pub[0] not in (2, 3):
        return b""
    return pub


def _leader_owns(swap):
    """Connor's check: kal_sig proves pkal for protocol 8 and later. Our bids are version 10."""
    try:
        proof = bytes.fromhex(swap.get("kal_sig") or "")
        pkal = bytes.fromhex((swap.get("recovery") or {}).get("their_pubkey") or "")
        bid_id = bytes.fromhex(swap.get("bid_msg_id") or "")
    except ValueError:
        return "The leader key proof is missing."
    if len(bid_id) != 28 or len(pkal) != 33 or len(proof) != 97:
        return "The leader key proof is missing."
    if not verify_key_proof(proof, "proof key owned for swap", bid_id):
        return "The leader key proof does not verify."
    if proof[:33] != pkal:
        return "The leader key proof is not their lock key."
    return ""


def _save_reply(tracked, refund_sig):
    """MSG3L plus the maker's refund of their own lock. Neither is broadcast."""
    bid_id = bytes.fromhex(tracked.get("bid_msg_id") or "")
    adaptor_ct = tracked.get("adaptor_ct") or ""
    if len(bid_id) != 28 or len(adaptor_ct) != 392 or not refund_sig:
        tracked["detail"] = "The reply is incomplete. It was not saved."
        return
    sign_pub = bytes.fromhex(tracked.get("pkaf") or "")
    enc_pub = bytes.fromhex(tracked.get("adaptor_enc_pub") or "")
    msg = bytes.fromhex(tracked.get("adaptor_msg") or "")
    if not verify_adaptor(sign_pub, enc_pub, msg, bytes.fromhex(adaptor_ct)):
        tracked["detail"] = "The adaptor signature did not verify. It was not saved."
        return
    coin = str(tracked.get("receive_coin") or "xbt")
    refund = tracked.get("their_refund_tx") or ""
    lock_script = bytes.fromhex(tracked.get("their_lock_script") or "")
    amount = int(tracked.get("recv_sats") or 0)
    if refund and lock_script and amount > 0 and not verify_refund_sig(
        coin, refund, lock_script, refund_sig, sign_pub, amount
    ):
        tracked["detail"] = "The refund signature did not verify. It was not saved."
        return
    spend = tracked.get("their_refund_spend_tx") or ""
    refund_script = bytes.fromhex(tracked.get("their_refund_script") or "")
    if spend and refund_script:
        spend_value = spent_value(bytes.fromhex(spend), bytes.fromhex(refund))
        if not verify_adaptor_tx(coin, spend, refund_script, adaptor_ct, sign_pub, enc_pub, spend_value):
            tracked["detail"] = "The adaptor signature did not verify. It was not saved."
            return
    tracked["reply_plain"] = sigs_payload(bid_id, bytes.fromhex(adaptor_ct), refund_sig).hex()
    tracked["detail"] = "The reply is signed and saved. It is not published yet."
    try:
        leader = bytes.fromhex(tracked.get("leader_refund_sig") or "")
        script = bytes.fromhex(tracked.get("their_lock_script") or "")
    except ValueError:
        return
    refund = tracked.get("their_refund_tx") or ""
    leader = _with_sighash(leader, coin)
    if leader and refund and script:
        tracked["their_refund_signed"] = add_witness(refund, [b"", leader, refund_sig, script])


def _claim_prompt(swap):
    """Ask the extension to open the release and sign our half of their lock spend."""
    spend = bytes.fromhex(swap.get("spend_tx") or "")
    esig = bytes.fromhex(swap.get("release_esig") or "")
    script = bytes.fromhex((swap.get("their_lock_script") or ""))
    lock_raw = bytes.fromhex(swap.get("their_lock_tx") or "")
    coin = str(swap.get("receive_coin") or "xbt")
    if not swap.get("their_lock_ok") or not spend or len(esig) != 196 or not script or not lock_raw:
        return None
    if not _TXID.fullmatch(str(swap.get("their_lock_txid") or "")):
        return None
    reason = _leader_owns(swap)
    if reason:
        swap["claim_error"] = reason
        return None
    try:
        pkh = p2wpkh(bytes.fromhex(swap.get("pkaf") or ""))[2:]
        check_claim(
            coin,
            spend,
            lock_raw,
            script,
            pkh,
            int(swap.get("a_fee_rate") or 0),
            swap.get("their_refund_tx") or "",
        )
        value = spent_value(spend, lock_raw)
        digest, sighash_type = contract_sighash(coin, spend, script, value)
    except (LightConfigError, ValueError, OverflowError) as exc:
        swap["claim_error"] = str(exc) or "Their spend was refused."
        return None
    return {
        "id": secrets.token_hex(8),
        "swap_id": swap["id"],
        "coin": coin,
        "purpose": "claim",
        "amount": str(swap.get("amount") or ""),
        "address": (swap.get("recovery") or {}).get("address") or "unknown",
        "locktime": 0,
        "counterparty_lock": {"txid": swap.get("their_lock_txid") or "00" * 32, "raw": swap.get("their_lock_tx") or "00"},
        "sighashes": [{"index": 0, "sighash": digest.hex(), "type": sighash_type}],
        "adaptor_open": {"ct": esig.hex(), "coin": str(swap.get("pay_coin") or "btc")},
    }


def _reply_prompt(swap, fields, coin):
    """Ask the extension to sign the follower reply. No private key is used here."""
    refund_tx = fields.get("a_lock_refund_tx") or b""
    spend_tx = fields.get("a_lock_refund_spend_tx") or b""
    lock_tx = fields.get("a_lock_tx") or b""
    lock_script = fields.get("a_lock_tx_script") or b""
    refund_script = fields.get("a_lock_refund_tx_script") or b""
    proof = fields.get("kbsl_dleag") or b""
    if not (refund_tx and spend_tx and lock_tx and lock_script and refund_script and len(proof) >= 33):
        return None
    try:
        refund_value = spent_value(refund_tx, lock_tx)
        spend_value = spent_value(spend_tx, refund_tx)
        refund_hash, sighash_type = contract_sighash(coin, refund_tx, lock_script, refund_value)
        spend_hash, _spend_type = contract_sighash(coin, spend_tx, refund_script, spend_value)
    except (LightConfigError, ValueError, OverflowError):
        return None
    return {
        "id": secrets.token_hex(8),
        "swap_id": swap["id"],
        "coin": coin,
        "purpose": "lock",
        "amount": str(swap.get("amount") or ""),
        "address": (swap.get("recovery") or {}).get("address") or "unknown",
        "locktime": 0,
        "sighashes": [{"index": 0, "sighash": refund_hash.hex(), "type": sighash_type}],
        "adaptor": {
            "msg": spend_hash.hex(),
            "encrypt_pub": proof[:33].hex(),
            "coin": coin,
        },
    }


def serve(state: LightState):
    host, port = state.config["listen"]
    httpd = ThreadingHTTPServer((host, port), make_handler(state))
    threading.Thread(target=_walk_loop, args=(state,), name="light-swap-walk", daemon=True).start()
    return httpd
