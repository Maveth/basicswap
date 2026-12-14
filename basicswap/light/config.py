# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

import json
import re

# Names that would make this process a wallet or a market maker.
_REFUSED = {
    "amm",
    "mnemonic",
    "private_key",
    "recovery_phrase",
    "seed",
    "wallet",
    "wallets",
    "wif",
    "xprv",
}
_TICKER = re.compile(r"^[a-z][a-z0-9]{1,11}$")
_HOSTPORT = re.compile(r"^[A-Za-z0-9.-]+:\d{1,5}$")


class LightConfigError(ValueError):
    pass


def _refuse_secret_names(obj, path):
    if isinstance(obj, dict):
        for key, value in obj.items():
            if str(key).lower() in _REFUSED:
                raise LightConfigError(
                    f"{path}{key} is refused: the light relay holds no keys and runs no AMM"
                )
            _refuse_secret_names(value, f"{path}{key}.")
    elif isinstance(obj, list):
        for i, value in enumerate(obj):
            _refuse_secret_names(value, f"{path}[{i}].")


def _listen(value):
    if not isinstance(value, str) or value.count(":") != 1:
        raise LightConfigError("listen must be host:port")
    host, port_s = value.rsplit(":", 1)
    if not host:
        raise LightConfigError("listen is missing a host")
    try:
        port = int(port_s)
    except ValueError as exc:
        raise LightConfigError("listen port is not a number") from exc
    if not 1 <= port <= 65535:
        raise LightConfigError("listen port is out of range")
    return host, port


def _electrum_server(ticker, entry):
    if not isinstance(entry, str):
        raise LightConfigError(f"{ticker} electrum entry must be a string")
    use_ssl = True
    text = entry
    if text.startswith("tcp://"):
        use_ssl = False
        text = text[len("tcp://") :]
    elif text.startswith("ssl://"):
        text = text[len("ssl://") :]
    if not _HOSTPORT.fullmatch(text):
        raise LightConfigError(f"{ticker} electrum entry must be host:port or tcp:// or ssl://")
    host, port_s = text.rsplit(":", 1)
    port = int(port_s)
    if not 1 <= port <= 65535:
        raise LightConfigError(f"{ticker} electrum port is out of range")
    return {"host": host, "port": port, "ssl": use_ssl}


def _coin(ticker, raw):
    if not isinstance(raw, dict):
        raise LightConfigError(f"{ticker} must be an object")
    backend = raw.get("backend")
    if backend in ("local", "rpc"):
        url = raw.get("rpc_url")
        if not isinstance(url, str) or not url.startswith(("http://", "https://")):
            raise LightConfigError(f"{ticker} rpc backend needs an http rpc_url")
        user = raw.get("rpc_user", "")
        password = raw.get("rpc_password", "")
        if not isinstance(user, str) or not isinstance(password, str):
            raise LightConfigError(f"{ticker} rpc_user and rpc_password must be strings")
        return {"backend": "rpc", "rpc_url": url, "rpc_user": user, "rpc_password": password}
    if backend == "evm":
        urls = raw.get("rpc")
        if not isinstance(urls, list) or not urls or not all(isinstance(url, str) and url.startswith("https://") for url in urls):
            raise LightConfigError(f"{ticker} evm backend needs https rpc urls")
        wei = raw.get("wei_per_unit", 10**10)
        if not isinstance(wei, int) or wei <= 0:
            raise LightConfigError(f"{ticker} wei_per_unit must be a positive integer")
        return {"backend": "evm", "rpc": list(urls), "wei_per_unit": wei}
    if backend in ("public", "electrum"):
        servers = raw.get("electrum")
        if not isinstance(servers, list) or not servers:
            raise LightConfigError(f"{ticker} electrum backend needs servers")
        return {"backend": "electrum", "electrum": [_electrum_server(ticker, item) for item in servers]}
    raise LightConfigError(f"{ticker} backend must be rpc, electrum, or evm")


def load_config(data):
    """Return a plain dict. `data` is the parsed JSON object."""
    if not isinstance(data, dict):
        raise LightConfigError("config must be a JSON object")
    _refuse_secret_names(data, "")
    host, port = _listen(data.get("listen", "127.0.0.1:12720"))
    relays = data.get("nostr_relays", [])
    if not isinstance(relays, list) or not all(
        isinstance(url, str) and url.startswith("wss://") for url in relays
    ):
        raise LightConfigError("nostr_relays must be a list of wss:// urls")
    coins_raw = data.get("coins")
    if not isinstance(coins_raw, dict) or not coins_raw:
        raise LightConfigError("coins must name at least one coin")
    coins = {}
    for ticker, raw in coins_raw.items():
        if not isinstance(ticker, str) or not _TICKER.fullmatch(ticker):
            raise LightConfigError(f"bad coin name {ticker!r}")
        coins[ticker] = _coin(ticker, raw)
    send = data.get("send", False)
    if not isinstance(send, bool):
        raise LightConfigError("send must be true or false")
    return {
        "listen": (host, port),
        "nostr_relays": list(relays),
        "coins": coins,
        "send": send,
        "pairs": _pairs(data.get("pairs"), coins),
    }


def _pairs(raw, coins):
    """None means this server has not named its trade pairs."""
    if raw is None:
        return None
    if not isinstance(raw, list):
        raise LightConfigError("pairs must be a list")
    out = []
    for item in raw:
        if not isinstance(item, (list, tuple)) or len(item) != 2:
            raise LightConfigError("a pair is two coin names")
        left, right = str(item[0]).lower(), str(item[1]).lower()
        if left == right or not _TICKER.fullmatch(left) or not _TICKER.fullmatch(right):
            raise LightConfigError("bad pair")
        if left not in coins or right not in coins:
            raise LightConfigError(f"pair {left}/{right} needs both coins configured")
        out.append([left, right])
    return out


def load_config_file(path):
    with open(path, "r", encoding="utf-8") as fh:
        return load_config(json.load(fh))
