# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

"""Per-signer swap records. One extension never receives another signer's trades."""

import secrets

from .config import LightConfigError

_STATES = {
    "pending": "Pending. Approve this amount in the extension.",
    "approved": "Approved. The server has this trade.",
    "watching": "In process. The server is watching this trade.",
    "needs_signature": "The extension still has to sign a chain step.",
    "locked": "Both sides are locked.",
    "claim": "Ready to claim. Approve the claim in the extension.",
    "complete": "Complete.",
    "refunding": "The timelock is open. The refund is going out.",
    "refunded": "Refunded.",
    "failed": "Failed.",
}


def open_swap(offer):
    if not isinstance(offer, dict):
        raise LightConfigError("offer is required")
    for key in ("id", "side", "amount", "coin"):
        if not isinstance(offer.get(key), str) or not offer[key]:
            raise LightConfigError(f"offer {key} is required")
    if offer["side"] not in ("buy", "sell"):
        raise LightConfigError("offer side must be buy or sell")
    return {
        "id": secrets.token_hex(8),
        "state": "pending",
        "offer_id": offer["id"],
        "side": offer["side"],
        "amount": offer["amount"],
        "coin": offer["coin"],
        "price": str(offer.get("price") or ""),
        "detail": _STATES["pending"],
        "maker": offer.get("maker") if isinstance(offer.get("maker"), str) else "",
        "maker_pk": offer.get("maker_pk") if isinstance(offer.get("maker_pk"), str) else "",
        "nets": offer.get("nets") if isinstance(offer.get("nets"), str) else "",
    }


def public_swap(swap, queued=0, forwarded=None):
    return {
        "id": swap["id"],
        "state": swap["state"],
        "offer_id": swap["offer_id"],
        "side": swap["side"],
        "amount": swap["amount"],
        "coin": swap["coin"],
        "price": swap["price"],
        "detail": swap["detail"],
        "recovery": swap.get("recovery") or {},
        "txid": swap.get("txid") or "",
        "confirmations": int(swap.get("confirmations") or 0),
        "their_lock_txid": swap.get("their_lock_txid") or "",
        "their_lock_confs": int(swap.get("their_lock_confs") or 0),
        "their_lock_ok": bool(swap.get("their_lock_ok")),
        "broadcast": bool(swap.get("broadcast")),
        "claim_sent": bool(swap.get("claim_sent")),
        "claim_error": bool(swap.get("claim_sent_error")),
        "pay_coin": swap.get("pay_coin") or "",
        "receive_coin": swap.get("receive_coin") or "",
        "relay": {
            "queued": queued,
            "forwarded": list(forwarded or []),
        },
    }


def advance(swap):
    """Move a saved approval forward when there is no lock transaction to send."""
    if swap["state"] == "approved" and not swap.get("signed_tx"):
        if not swap.get("bid_plain") and not swap.get("bid_event"):
            swap["state"] = "failed"
            swap["detail"] = "The bid was not built, so nothing was sent."
            return True
        swap["state"] = "watching"
        if swap.get("bid_event"):
            swap["detail"] = "The bid was sent. Waiting for the maker to accept."
        elif not (swap.get("recovery") or {}).get("tx"):
            swap["detail"] = "The bid is saved. Waiting for it to be sealed and sent."
        else:
            swap["detail"] = _STATES["watching"]
        return True
    return False


def settle_claim(swap):
    """A broadcast claim is finished. A later lock check must not call it a mempool wait."""
    if not swap.get("claim_sent") or swap.get("claim_sent_error"):
        return False
    changed = False
    if swap.get("state") != "complete":
        swap["state"] = "complete"
        changed = True
    detail = str(swap.get("detail") or "")
    if detail.startswith("The lock is in the mempool") or detail.startswith("Our lock has "):
        swap["detail"] = "The claim is on the network."
        changed = True
    return changed


def apply_watch(swap, view):
    """Record what the network says about a lock this relay sent."""
    if not isinstance(view, dict) or not view.get("found"):
        return False
    confirmations = int(view.get("confirmations") or 0)
    if confirmations < 0:
        confirmations = 0
    changed = swap.get("confirmations") != confirmations
    swap["confirmations"] = confirmations
    if settle_claim(swap):
        return True
    if swap.get("claim_sent"):
        return changed
    if swap.get("state") != "watching":
        changed = True
    swap["state"] = "watching"
    if confirmations > 0:
        word = "confirmation" if confirmations == 1 else "confirmations"
        detail = f"Our lock has {confirmations} {word}. The server is waiting for the other side."
    else:
        detail = "The lock is in the mempool. The server is watching it."
    if swap.get("detail") != detail:
        changed = True
    swap["detail"] = detail
    return changed
