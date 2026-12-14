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
import threading
import time
import urllib.error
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
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", "replace")
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError as err:
            raise BackendError(f"node did not answer: {exc}") from err
        message = (payload.get("error") or {}).get("message") or f"node did not answer: {exc}"
        raise BackendError(message) from exc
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


def electrum_session(server, calls, timeout=20):
    """Speak protocol 1.4 through 1.8, then run calls on that connection.

    XBT Electrum servers refuse header reads until the client offers that range.
    A one-shot 1.4 request is not enough.
    """
    host, port, use_ssl = server["host"], int(server["port"]), server["ssl"]
    try:
        raw = socket.create_connection((host, port), timeout=timeout)
    except OSError as exc:
        raise BackendError(f"{host}:{port} did not answer: {exc}") from exc
    try:
        if use_ssl:
            sock = ssl.create_default_context().wrap_socket(raw, server_hostname=host)
        else:
            sock = raw
        try:
            sock.settimeout(timeout)

            def call(method, params):
                req = json.dumps({"id": 1, "method": method, "params": params}) + "\n"
                sock.sendall(req.encode("utf-8"))
                data = _read_line(sock)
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

            call("server.version", ["BasicSwap", ["1.4", "1.8"]])
            return [call(method, params) for method, params in calls]
        finally:
            if sock is not raw:
                sock.close()
    finally:
        raw.close()


def electrum_utxos(coin, scripthash, timeout=20):
    """Confirmed Electrum outputs for an address, in satoshis."""
    _server, (tip, utxos) = _first_electrum(
        coin["electrum"],
        [
            ("blockchain.headers.subscribe", []),
            ("blockchain.scripthash.listunspent", [scripthash]),
        ],
        timeout,
    )
    found = []
    for utxo in utxos or []:
        height = int(utxo.get("height") or 0)
        if height <= 0:
            continue
        found.append({
            "txid": utxo.get("tx_hash") or "",
            "vout": int(utxo.get("tx_pos") or 0),
            "value": int(utxo.get("value") or 0),
            "height": height,
            "tip": int(tip.get("height") or 0) if isinstance(tip, dict) else 0,
        })
    return found


def _first_electrum(servers, calls, timeout):
    last = None
    for server in servers:
        try:
            return server, electrum_session(server, calls, timeout)
        except BackendError as exc:
            last = exc
    if last:
        raise last
    raise BackendError("no electrum server is configured")


_FORK_HEIGHT = 961640


def coinbase_maturity(coin, height):
    """Confirmations before a coinbase can be spent. XBT after the fork is 25920. Bitcoin is 100."""
    if coin == "xbt" and height >= _FORK_HEIGHT:
        return 25920
    return 100


def split_coinbase(unspents, tip, coin):
    """Split outputs into spendable, unconfirmed, and immature coinbase."""
    spendable = 0.0
    locked = 0.0
    pending = 0.0
    txs = []
    for utxo in unspents or []:
        amount = float(utxo.get("amount") or 0)
        height = int(utxo.get("height") or 0)
        confs = (tip - height + 1) if height > 0 else 0
        if height <= 0:
            pending += amount
            state = "pending"
        elif utxo.get("coinbase") and confs < coinbase_maturity(coin, height):
            locked += amount
            state = "locked"
        else:
            spendable += amount
            state = "confirmed"
        txs.append({
            "txid": utxo.get("txid") or "",
            "amount": amount,
            "height": height,
            "state": state,
        })
    return {
        "spendable": spendable,
        "locked": locked,
        "pending": pending,
        "amount": spendable,
        "txs": txs,
    }


_scan_lock = threading.Lock()
_balance_cache = {}


def _scan_address(coin, address, timeout, opener):
    """One UTXO scan at a time. A second request must not abort the one already running."""
    args = (coin["rpc_url"], coin["rpc_user"], coin["rpc_password"])
    try:
        return _rpc(*args, "scantxoutset", ["start", [f"addr({address})"]], timeout, opener=opener)
    except BackendError as exc:
        if "already in progress" not in str(exc):
            raise
        raise BackendError("balance scan is already running") from exc


def _raw_is_coinbase(raw_hex):
    """A coinbase input has a null previous transaction and output index."""
    try:
        raw = bytes.fromhex(raw_hex)
    except ValueError:
        return False
    if len(raw) < 42:
        return False
    i = 4
    if raw[i:i + 2] == b"\x00\x01":
        i += 2
    if i >= len(raw):
        return False
    count = raw[i]
    i += 1
    if count == 0xfd:
        i += 2
    elif count == 0xfe:
        i += 4
    elif count == 0xff:
        i += 8
    if i + 36 > len(raw):
        return False
    return raw[i:i + 32] == b"\x00" * 32 and raw[i + 32:i + 36] == b"\xff" * 4


def _evm_rpc(url, method, params, timeout, opener=None):
    body = json.dumps({"jsonrpc": "2.0", "id": "light", "method": method, "params": params}).encode("utf-8")
    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"})
    open_fn = opener or urllib.request.urlopen
    try:
        with open_fn(req, timeout=timeout) as res:
            payload = json.loads(res.read().decode("utf-8"))
    except (OSError, json.JSONDecodeError, urllib.error.URLError) as exc:
        raise BackendError(str(exc)) from exc
    if not isinstance(payload, dict) or payload.get("error"):
        raise BackendError("the chain did not answer")
    return payload.get("result")


def _evm_balance(coin, address, timeout, opener):
    if not isinstance(address, str) or not address.startswith("0x") or len(address) != 42:
        raise BackendError("an EVM balance needs the account address")
    last = "the chain did not answer"
    for url in coin["rpc"]:
        try:
            result = _evm_rpc(url, "eth_getBalance", [address, "latest"], timeout, opener)
            wei = int(result, 16)
        except (BackendError, TypeError, ValueError) as exc:
            last = str(exc)
            continue
        unit = int(coin["wei_per_unit"]) * 10**8
        amount = wei / unit
        return {"spendable": amount, "locked": 0.0, "pending": 0.0, "amount": amount, "txs": []}
    raise BackendError(last)


def address_balance(coin, ticker, address, scripthash=None, timeout=20, opener=None):
    """Spendable coins at an address, and immature coinbase held back."""
    if coin["backend"] == "evm":
        return _evm_balance(coin, address, timeout, opener)
    if coin["backend"] == "rpc":
        key = (ticker, address)
        cached = _balance_cache.get(key)
        if cached and time.time() - cached["at"] < 180:
            return cached["parts"]
        with _scan_lock:
            cached = _balance_cache.get(key)
            if cached and time.time() - cached["at"] < 180:
                return cached["parts"]
            if cached:
                try:
                    result = _scan_address(coin, address, max(timeout, 180), opener)
                except BackendError as exc:
                    if "already running" in str(exc):
                        return cached["parts"]
                    raise
            else:
                result = _scan_address(coin, address, max(timeout, 180), opener)
            if not isinstance(result, dict):
                raise BackendError("the node returned no balance")
            parts = split_coinbase(result.get("unspents"), int(result.get("height") or 0), ticker)
            _balance_cache[key] = {"at": time.time(), "parts": parts}
            return parts
    if not scripthash:
        raise BackendError("electrum balance needs a scripthash")
    server, (tip, utxos) = _first_electrum(
        coin["electrum"],
        [
            ("blockchain.headers.subscribe", []),
            ("blockchain.scripthash.listunspent", [scripthash]),
        ],
        timeout,
    )
    height = int(tip.get("height") or 0) if isinstance(tip, dict) else 0
    utxos = utxos or []
    parsed = []
    for utxo in utxos:
        born = int(utxo.get("height") or 0)
        amount = int(utxo.get("value") or 0) / 1e8
        is_cb = False
        if born > 0:
            try:
                raw_tx = electrum_session(server, [("blockchain.transaction.get", [utxo.get("tx_hash")])], timeout)[0]
            except BackendError:
                raw_tx = ""
            is_cb = isinstance(raw_tx, str) and _raw_is_coinbase(raw_tx)
        parsed.append({
            "amount": amount,
            "height": born,
            "coinbase": is_cb,
            "txid": utxo.get("tx_hash") or "",
        })
    return split_coinbase(parsed, height, ticker)


def chain_up(coin, timeout=4, opener=None):
    """True when this coin's node or Electrum server answers."""
    if coin["backend"] == "evm":
        last = None
        for url in coin["rpc"]:
            try:
                _evm_rpc(url, "eth_blockNumber", [], timeout, opener)
                return True
            except BackendError as exc:
                last = exc
        if last:
            raise last
        return False
    if coin["backend"] == "rpc":
        _rpc(coin["rpc_url"], coin["rpc_user"], coin["rpc_password"], "getblockcount", [], timeout, opener=opener)
        return True
    _first_electrum(coin["electrum"], [], timeout)
    return True


def broadcast_tx(coin, raw_hex, timeout=20, opener=None):
    """Send a signed transaction. The caller already saved it."""
    if not isinstance(raw_hex, str) or not raw_hex:
        raise BackendError("there is no transaction to send")
    if coin["backend"] == "rpc":
        result = _rpc(
            coin["rpc_url"],
            coin["rpc_user"],
            coin["rpc_password"],
            "sendrawtransaction",
            [raw_hex],
            timeout,
            opener=opener,
        )
        if not isinstance(result, str) or len(result) != 64:
            raise BackendError("the node did not accept the transaction")
        return result
    last = None
    for server in coin["electrum"]:
        try:
            result = electrum_session(
                server,
                [("blockchain.transaction.broadcast", [raw_hex])],
                timeout,
            )[0]
            if not isinstance(result, str) or len(result) != 64:
                raise BackendError("the electrum server did not accept the transaction")
            return result
        except BackendError as exc:
            last = exc
    raise last or BackendError("no electrum server is configured")


def raw_tx(coin, txid, timeout=20):
    """The transaction hex from Electrum. The witness is what a refund spend carries."""
    if coin.get("backend") != "electrum":
        raise BackendError("a raw transaction needs an electrum server")
    last = None
    for server in coin["electrum"]:
        try:
            raw = electrum_session(server, [("blockchain.transaction.get", [txid])], timeout)[0]
        except BackendError as exc:
            last = exc
            continue
        if isinstance(raw, str) and raw:
            return raw
    raise last or BackendError("the transaction was not found")


def tx_status(coin, txid, timeout=20, opener=None):
    """Confirmations of a transaction this relay already sent. Missing is zero."""
    if coin["backend"] == "rpc":
        try:
            result = _rpc(
                coin["rpc_url"],
                coin["rpc_user"],
                coin["rpc_password"],
                "getrawtransaction",
                [txid, True],
                timeout,
                opener=opener,
            )
        except BackendError:
            return {"found": False, "confirmations": 0}
        found = _as_tx(result)
        return {"found": True, "confirmations": int(found["confirmations"])}
    last = None
    for server in coin["electrum"]:
        try:
            raw_tx = electrum_session(server, [("blockchain.transaction.get", [txid, True])], timeout)[0]
        except (BackendError, OSError, TimeoutError):
            try:
                raw_tx = electrum_session(server, [("blockchain.transaction.get", [txid])], timeout)[0]
            except (BackendError, OSError, TimeoutError) as exc:
                last = exc
                continue
        if isinstance(raw_tx, dict) and raw_tx.get("confirmations") is not None:
            return {"found": True, "confirmations": max(0, int(raw_tx.get("confirmations") or 0))}
        if isinstance(raw_tx, dict):
            raw_tx = raw_tx.get("hex") or ""
        if not isinstance(raw_tx, str) or not raw_tx:
            return {"found": False, "confirmations": 0}
        try:
            merkle, tip = electrum_session(
                server,
                [
                    ("blockchain.transaction.get_merkle", [txid]),
                    ("blockchain.headers.subscribe", []),
                ],
                timeout,
            )
        except BackendError:
            return {"found": True, "confirmations": 0}
        height = merkle.get("block_height") if isinstance(merkle, dict) else None
        tip_height = tip.get("height") if isinstance(tip, dict) else None
        if not isinstance(height, int) or not isinstance(tip_height, int) or tip_height < height:
            return {"found": True, "confirmations": 0}
        return {"found": True, "confirmations": tip_height - height + 1}
    if last:
        raise last
    return {"found": False, "confirmations": 0}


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
