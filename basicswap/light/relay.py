# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

"""Forward a BasicSwap Nostr event that someone else has already signed.

Kind 4859 and the tag ["t", "bsx"] match the network this tree speaks.
This module has no private key and cannot produce a signature.
"""

import json
import re

_HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")
_HEX_SIG = re.compile(r"^[0-9a-fA-F]{128}$")
_KIND = 4859
_TAG = "bsx"


class RelayError(ValueError):
    pass


def check_event(event):
    if not isinstance(event, dict):
        raise RelayError("event must be an object")
    if event.get("kind") != _KIND:
        raise RelayError("event kind must be 4859")
    if not _HEX64.fullmatch(str(event.get("pubkey", ""))):
        raise RelayError("event pubkey is missing")
    if not _HEX64.fullmatch(str(event.get("id", ""))):
        raise RelayError("event id is missing")
    if not _HEX_SIG.fullmatch(str(event.get("sig", ""))):
        raise RelayError("event signature is missing")
    tags = event.get("tags")
    if not isinstance(tags, list) or ["t", _TAG] not in tags:
        raise RelayError("event is not tagged bsx")
    if not isinstance(event.get("content"), str):
        raise RelayError("event content must be a string")
    if not isinstance(event.get("created_at"), int):
        raise RelayError("event created_at must be an integer")
    return event


def event_message(event):
    """The Nostr frame a relay accepts. The signature is the one already on the event."""
    check_event(event)
    return json.dumps(["EVENT", event], separators=(",", ":"))
