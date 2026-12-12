# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

"""Speak to the BasicSwap Nostr relays as a client.

These are the same default relays the node uses. This process publishes
an event the signer already signed. It does not run a relay of its own.
"""

import websocket

# Keep this list the same as basicswap.network.nostr.nostr.DEFAULT_NOSTR_RELAYS.
DEFAULT_RELAYS = (
    "wss://relay.primal.net",
    "wss://nos.lol",
    "wss://relay.damus.io",
    "wss://relay.momostr.pink",
    "wss://nostr.mom",
)


class NostrLinkError(RuntimeError):
    pass


def connect(url, timeout=8):
    """Open a relay websocket and return it. The caller closes it."""
    try:
        return websocket.create_connection(url, timeout=timeout)
    except Exception as exc:
        raise NostrLinkError(f"{url} did not connect: {exc}") from exc


def probe(url, timeout=8) -> str:
    sock = connect(url, timeout=timeout)
    try:
        sock.settimeout(timeout)
        try:
            reply = sock.recv()
        except Exception:
            reply = ""
        return reply if isinstance(reply, str) else ""
    finally:
        sock.close()


def forward_event(url, frame, timeout=8):
    sock = connect(url, timeout=timeout)
    try:
        sock.send(frame)
        sock.settimeout(2)
        try:
            reply = sock.recv()
        except Exception:
            reply = ""
        if isinstance(reply, str) and '"OK"' in reply and ",false," in reply.replace(" ", ""):
            raise NostrLinkError(f"{url} refused the event")
        return reply if isinstance(reply, str) else ""
    finally:
        sock.close()
