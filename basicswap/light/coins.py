# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

"""Coin classes from Connor's chainparams. The relay does not grow a second list.

His interface imports coincurve, which this host does not have, and this
package is also named basicswap, so the file is read directly. Script coins
share one lock. XBT uses his unified sighash. Scriptless and EVM coins stay
on his own paths and are not forced through this one.
"""

import re

_PARAMS = "/mnt/Apps/src/basicswap/basicswap/chainparams.py"


def _ids():
    text = open(_PARAMS, encoding="utf-8").read()
    start = text.index("class Coins")
    ids = {}
    for line in text[start:].splitlines()[1:]:
        if line.startswith("class ") or (line and not line[0].isspace() and not line.startswith("#")):
            break
        match = re.match(r"\s+([A-Z][A-Z0-9_]*)\s*=\s*(\d+)", line)
        if match:
            ids[match.group(1)] = int(match.group(2))
    return ids


def _group(text, name, ids):
    match = re.search(name + r"\s*=\s*\((.*?)\)", text, re.S)
    if not match:
        return frozenset()
    return frozenset(ids[item] for item in re.findall(r"Coins\.([A-Z0-9_]+)", match.group(1)) if item in ids)


_IDS = _ids()
_TEXT = open(_PARAMS, encoding="utf-8").read()
_SCRIPTLESS = _group(_TEXT, "scriptless_coins", _IDS)
_EVM = _group(_TEXT, "evm_contract_coins", _IDS)

_TICKER = {
    "part": "PART",
    "btc": "BTC",
    "ltc": "LTC",
    "dcr": "DCR",
    "nmc": "NMC",
    "xmr": "XMR",
    "wow": "WOW",
    "pivx": "PIVX",
    "dash": "DASH",
    "firo": "FIRO",
    "bch": "BCH",
    "doge": "DOGE",
    "eth": "ETH",
    "stable": "STABLE",
    "arc": "ARC",
    "usdc": "ARC",
    "xbt": "XBT",
}

_SEGWIT = ("BTC", "LTC", "NMC")


def coin(ticker):
    name = _TICKER.get(str(ticker or "").lower())
    if name is None:
        return None
    return _IDS.get(name)


def kind(ticker):
    """How this coin locks. The groups are the ones in his chainparams."""
    item = coin(ticker)
    if item is None:
        return "unsupported"
    if item == _IDS.get("XBT"):
        return "xbt"
    if item == _IDS.get("BCH"):
        return "bch"
    if item in _EVM:
        return "evm"
    if item in _SCRIPTLESS:
        return "scriptless"
    name = _TICKER.get(str(ticker or "").lower())
    if name in _SEGWIT:
        return "segwit"
    return "unsupported"


def site_trades(pairs, left, right):
    """A missing list does not add a second limit. A list is the only pairs this site trades."""
    if pairs is None:
        return True
    want = {str(left or "").lower(), str(right or "").lower()}
    if "" in want or len(want) != 2:
        return False
    for item in pairs:
        if not isinstance(item, (list, tuple)) or len(item) != 2:
            continue
        if {str(item[0]).lower(), str(item[1]).lower()} == want:
            return True
    return False


def pair_ready(pay, receive):
    """True when both legs use the script lock this relay already checks."""
    return kind(pay) in ("xbt", "segwit") and kind(receive) in ("xbt", "segwit")


def not_ready(pay, receive):
    bad = pay if kind(pay) not in ("xbt", "segwit") else receive
    group = kind(bad)
    if group == "scriptless":
        return f"{bad.upper()} uses BasicSwap's scriptless swap. This relay does not run that path yet."
    if group == "evm":
        return f"{bad.upper()} uses BasicSwap's contract swap. This relay does not run that path yet."
    if group == "bch":
        return "BCH uses BasicSwap's own lock. This relay does not run that path yet."
    return f"{str(bad).upper()} is not on this relay's script path yet."


def uses_unified(ticker):
    return kind(ticker) == "xbt"


def interface_name(ticker):
    """Which of his coin classes runs this ticker. Empty when this path does not."""
    name = str(ticker or "").lower()
    if kind(name) == "xbt":
        return "xbt"
    if name in ("btc", "ltc", "nmc"):
        return name
    if kind(name) == "segwit":
        return "btc"
    return ""


def type_byte(ticker):
    return 0x21 if uses_unified(ticker) else 1


def coin_id(ticker):
    item = coin(ticker)
    return int(item) if item is not None else 0


def receive_leg(pay, quoted):
    pay_name = str(pay or "").lower()
    other = str(quoted or "").lower()
    if pay_name == "xbt":
        return other or "btc"
    return "xbt"
