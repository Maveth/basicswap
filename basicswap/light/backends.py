# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

"""Ask a local node or a public Electrum server whether a transaction exists.

This process never spends. The signer decides what is signed.
"""

import base64
import json
import socket
import ssl
import urllib.request

from .config import LightConfigError


class BackendError(RuntimeError):
    pass


def _rpc(url, user, password, method, params, timeout, opener=None):
    body = json.dumps(
        {"jsonrpc": "1.0", "id": "light", "method": method, "params": params}
    ).encode("utf-8")
    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"})
    if user or password:
        token = base64.b64encode(f"{user}:{password}".encode()).decode("ascii")
        req.add_header("Authorization", f"Basic {token}")
    open_url = opener.open if opener is not None else urllib.request.urlopen
    try:
        with open_url(req, timeout=timeout) as res:
            payload = json.loads(res.read().decode("utf-8"))
    except OSError as exc:
        raise BackendError(f"node did not answer: {exc}") from exc
    if payload.get("error"):
        message = payload["error"].get("message", "rpc error")
        raise BackendError(message)
    return payload.get("result")


def _read_line(sock):
    data = b""
    while b"\n" not in data:
        chunk = sock.recv(4096)
        if not chunk:
            break
        data += chunk
        if len(data) > 2_000_000:
            raise BackendError("electrum reply is too large")
    return data


def _electrum(host, port, method, params, timeout, use_ssl=True):
    req = json.dumps({"id": 1, "method": method, "params": params}) + "\n"
    try:
        raw = socket.create_connection((host, port), timeout=timeout)
    except OSError as exc:
        raise BackendError(f"{host}:{port} did not answer: {exc}") from exc
    try:
        if use_ssl:
            ctx = ssl.create_default_context()
            sock = ctx.wrap_socket(raw, server_hostname=host)
        else:
            sock = raw
        try:
            sock.sendall(req.encode("utf-8"))
            data = _read_line(sock)
        finally:
            if sock is not raw:
                sock.close()
    finally:
        raw.close()
    if not data:
        raise BackendError(f"{host}:{port} closed without a reply")
    try:
        payload = json.loads(data.split(b"\n", 1)[0].decode("utf-8"))
    except json.JSONDecodeError as exc:
        raise BackendError(f"{host}:{port} sent a bad reply") from exc
    if payload.get("error"):
        message = payload["error"].get("message", "electrum error")
        raise BackendError(message)
    return payload.get("result")


def _as_tx(result):
    if not isinstance(result, dict):
        raise BackendError("the node returned no transaction")
    raw = result.get("hex")
    confirmations = result.get("confirmations", 0)
    if not isinstance(raw, str) or not raw:
        raise BackendError("the node returned no transaction")
    if not isinstance(confirmations, int):
        confirmations = 0
    return {"hex": raw, "confirmations": confirmations}


def electrum_command(server, method, params, timeout=20):
    """One Electrum JSON-RPC call. `ssl` false is a private plaintext server."""
    return _electrum(
        server["host"], server["port"], method, params, timeout, use_ssl=server["ssl"]
    )


def lookup_tx(coin, txid, timeout=20, opener=None):
    if coin["backend"] == "rpc":
        result = _rpc(
            coin["rpc_url"],
            coin["rpc_user"],
            coin["rpc_password"],
            "getrawtransaction",
            [txid, True],
            timeout,
            opener=opener,
        )
        return _as_tx(result)
    last = None
    for server in coin["electrum"]:
        try:
            result = _electrum(
                server["host"],
                server["port"],
                "blockchain.transaction.get",
                [txid, True],
                timeout,
                use_ssl=server["ssl"],
            )
            return _as_tx(result)
        except BackendError as exc:
            last = exc
    raise last or BackendError("no electrum server is configured")


def coin_or_raise(config, ticker):
    coin = config["coins"].get(ticker)
    if coin is None:
        raise LightConfigError(f"{ticker} is not configured")
    return coin
