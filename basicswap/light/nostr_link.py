# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

"""Speak to the BasicSwap Nostr relays as a client.

These are the same default relays the node uses. This process publishes
an event the signer already signed. It does not run a relay of its own.
"""

import json
import time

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


def listen(url, on_event, stop, timeout=20):
    """Read kind 4859 events until stop is set. The caller reconnects."""
    sock = connect(url, timeout=8)
    try:
        sock.settimeout(timeout)
        sock.send(json.dumps(["REQ", "light", {"kinds": [4859], "#t": ["bsx"]}]))
        while not stop.is_set():
            try:
                raw = sock.recv()
            except Exception:
                if stop.is_set():
                    break
                continue
            if not isinstance(raw, str) or not raw:
                continue
            try:
                msg = json.loads(raw)
            except ValueError:
                continue
            if isinstance(msg, list) and len(msg) >= 3 and msg[0] == "EVENT" and isinstance(msg[2], dict):
                on_event(msg[2])
    finally:
        sock.close()


def read_ok(raw, event_id):
    """True when this relay text accepts the event. None when it is some other message."""
    if not isinstance(raw, str) or not isinstance(event_id, str):
        return None
    found = None
    for line in raw.split("\n"):
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except ValueError:
            continue
        if not isinstance(msg, list) or len(msg) < 3 or msg[0] != "OK":
            continue
        if str(msg[1]).lower() != event_id.lower():
            continue
        if msg[2] is True:
            found = True
        else:
            raise NostrLinkError("the relay refused the event")
    return found


def _frame_id(frame):
    try:
        parsed = json.loads(frame)
    except ValueError as exc:
        raise NostrLinkError("the event frame is not a message") from exc
    event = parsed[1] if isinstance(parsed, list) and len(parsed) > 1 else None
    event_id = event.get("id") if isinstance(event, dict) else ""
    if not isinstance(event_id, str) or len(event_id) != 64:
        raise NostrLinkError("the event frame has no id")
    return event_id


def forward_event(url, frame, timeout=8):
    """Publish one signed event. It counts only after the relay returns OK true."""
    event_id = _frame_id(frame)
    sock = connect(url, timeout=timeout)
    try:
        sock.send(frame)
        sock.settimeout(timeout)
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                reply = sock.recv()
            except Exception:
                break
            if read_ok(reply, event_id) is True:
                return reply if isinstance(reply, str) else ""
        raise NostrLinkError(f"{url} did not accept the event")
    finally:
        sock.close()
