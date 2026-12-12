# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

"""HTTP front for the light relay.

/v1/info and /v1/pair are the only open calls. Everything after pairing
arrives sealed. /v1/ask is accepted only from the same machine, so a
public website cannot enqueue a signature by itself.
"""

import json
import re
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .backends import BackendError, coin_or_raise, lookup_tx
from .channel import Channel
from .config import LightConfigError
from .relay import RelayError, check_event, event_message

_PURPOSES = ("bid", "lock", "refund", "claim")
_TXID = re.compile(r"^[0-9a-fA-F]{64}$")
_MAX_BODY = 256 * 1024


class LightState:
    def __init__(self, config, sender=None, opener=None):
        self.config = config
        self.channel = Channel()
        self.pair_code = secrets.token_hex(16)
        self.pending = {}
        self.approved = {}
        self.sender = sender
        self.opener = opener
        self._lock = threading.Lock()

    def info(self):
        return {
            "service": "basicswap-light",
            "wallets": False,
            "amm": False,
            "paired": self.channel.paired,
            "coins": {name: coin["backend"] for name, coin in self.config["coins"].items()},
            "nostr_relays": len(self.config["nostr_relays"]),
        }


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
    allowed = {"id", "coin", "purpose", "amount", "address", "locktime", "counterparty_lock"}
    extra = set(req) - allowed
    if extra:
        raise LightConfigError("request has a field the signer does not show")


def _read_json(handler):
    length = int(handler.headers.get("Content-Length", "0"))
    if length < 0 or length > _MAX_BODY:
        raise LightConfigError("body is the wrong size")
    raw = handler.rfile.read(length)
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise LightConfigError("body is not JSON") from exc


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
            if self.path != "/v1/info":
                self._error(404, "not found")
                return
            self._send(200, state.info())

        def do_POST(self):
            try:
                if self.path == "/v1/pair":
                    self._pair()
                elif self.path == "/v1/box":
                    self._box()
                elif self.path == "/v1/ask":
                    self._ask()
                else:
                    self._error(404, "not found")
            except LightConfigError as exc:
                self._error(400, str(exc))
            except (BackendError, RelayError, ValueError) as exc:
                self._error(400, str(exc))

        def _pair(self):
            body = _read_json(self)
            if state.channel.paired:
                self._error(409, "a signer is already paired")
                return
            code = body.get("code") if isinstance(body, dict) else None
            expected = state.pair_code
            if (
                not expected
                or not isinstance(code, str)
                or len(code) != len(expected)
                or not secrets.compare_digest(code, expected)
            ):
                self._error(403, "pairing code was refused")
                return
            try:
                peer = bytes.fromhex(body.get("channel_public", ""))
                approval = bytes.fromhex(body.get("approval_public", ""))
            except ValueError as exc:
                raise LightConfigError("pairing keys are not hex") from exc
            state.channel.pair(peer, approval)
            state.pair_code = ""
            self._send(200, {"channel_public": state.channel.public.hex(), "wallets": False, "amm": False})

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
                state.pending[req["id"]] = req
            self._send(200, {"id": req["id"]})

        def _box(self):
            if not state.channel.paired:
                self._error(409, "no signer is paired")
                return
            length = int(self.headers.get("Content-Length", "0"))
            if length < 0 or length > _MAX_BODY:
                self._error(400, "body is the wrong size")
                return
            try:
                message = state.channel.open(self.rfile.read(length))
            except ValueError as exc:
                self._error(400, str(exc))
                return
            if not isinstance(message, dict):
                self._error(400, "message must be an object")
                return
            reply = self._dispatch(message)
            self._send(200, state.channel.seal(reply), "application/octet-stream")

        def _dispatch(self, message):
            op = message.get("op")
            if op == "next":
                with state._lock:
                    item = next(iter(state.pending.values()), None)
                return {"ok": True, "request": item}
            if op == "decision":
                return self._decision(message)
            if op == "verify":
                return self._verify(message)
            if op == "relay":
                return self._relay(message)
            raise LightConfigError("unknown op")

        def _decision(self, message):
            ident = message.get("id")
            sig_hex = message.get("signature")
            with state._lock:
                req = state.pending.get(ident)
            if req is None:
                raise LightConfigError("that request is not waiting")
            try:
                signature = bytes.fromhex(sig_hex)
            except (TypeError, ValueError) as exc:
                raise LightConfigError("signature is not hex") from exc
            if not state.channel.approval_valid(req, signature):
                raise LightConfigError("approval signature does not match the request")
            with state._lock:
                state.pending.pop(ident, None)
                state.approved[ident] = sig_hex
            return {"ok": True, "id": ident}

        def _verify(self, message):
            ticker = message.get("coin")
            txid = message.get("txid")
            if not isinstance(ticker, str) or not isinstance(txid, str) or not _TXID.fullmatch(txid):
                raise LightConfigError("verify needs a coin and a txid")
            coin = coin_or_raise(state.config, ticker)
            found = lookup_tx(coin, txid, opener=state.opener)
            return {"ok": True, "coin": ticker, "txid": txid, **found}

        def _relay(self, message):
            event = check_event(message.get("event"))
            relays = state.config["nostr_relays"]
            if not relays:
                return {"ok": True, "forwarded": False, "reason": "no nostr relay is configured"}
            if state.sender is None:
                raise RelayError("nostr forwarding is not connected")
            frame = event_message(event)
            for url in relays:
                state.sender(url, frame)
            return {"ok": True, "forwarded": True, "relays": len(relays)}

    return Handler


def serve(state: LightState):
    host, port = state.config["listen"]
    httpd = ThreadingHTTPServer((host, port), make_handler(state))
    return httpd
