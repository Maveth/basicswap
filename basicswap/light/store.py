# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

"""Disk copy of incomplete swaps.

A bid that times out or cannot be refunded is counted as a failed swap.
The file keeps the recovery record so a restart can still finish or refund it.
Private keys are refused.
"""

import json
import os
import tempfile
import threading

from .config import LightConfigError

_SECRET = {
    "kbvl",
    "mnemonic",
    "private",
    "private_key",
    "recovery_phrase",
    "seed",
    "view_key",
    "view_keys",
    "vkbvf",
    "vkbvl",
    "wif",
    "xprv",
}


def _assert_public(obj, path=""):
    if isinstance(obj, dict):
        for key, value in obj.items():
            if str(key).lower() in _SECRET:
                raise LightConfigError(f"refusing to store {path}{key}")
            _assert_public(value, f"{path}{key}.")
    elif isinstance(obj, list):
        for index, value in enumerate(obj):
            _assert_public(value, f"{path}[{index}].")


class SwapStore:
    """One file per user when path is a directory. A .json path stays one file for tests."""

    def __init__(self, path):
        self.path = path
        self.split = not str(path).endswith(".json")
        self._lock = threading.Lock()
        self.rows = {}
        self._load()

    def _load(self):
        if self.split:
            os.makedirs(self.path, mode=0o700, exist_ok=True)
            for name in os.listdir(self.path):
                if not name.endswith(".json"):
                    continue
                owner = name[:-5]
                with open(os.path.join(self.path, name), "r", encoding="utf-8") as handle:
                    row = json.load(handle)
                _assert_public(row)
                self.rows[owner] = row
            return
        if not os.path.isfile(self.path):
            return
        with open(self.path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
        rows = data.get("rows") if isinstance(data, dict) else None
        if not isinstance(rows, dict):
            raise LightConfigError("swap store is not a record of signers")
        _assert_public(rows)
        self.rows = rows

    def read(self, owner):
        with self._lock:
            row = self.rows.get(owner)
            if not isinstance(row, dict):
                return None
            return json.loads(json.dumps(row))

    def write(self, owner, swaps, pending, approved, outbox=None, sent=None):
        row = {
            "swaps": swaps,
            "pending": pending,
            "approved": approved,
            "outbox": outbox or {},
            "sent": sent or {},
        }
        _assert_public(row)
        with self._lock:
            self.rows[owner] = json.loads(json.dumps(row))
            if self.split:
                self._write_owner(owner)
            else:
                self._write()

    def has_recovery(self, owner, swap_id):
        with self._lock:
            row = self.rows.get(owner) or {}
            swap = (row.get("swaps") or {}).get(swap_id)
            return isinstance(swap, dict) and isinstance(swap.get("recovery"), dict)

    def _write_owner(self, owner):
        if not isinstance(owner, str) or len(owner) < 32:
            raise LightConfigError("user id is not a connection key")
        safe = "".join(ch for ch in owner.lower() if ch in "0123456789abcdef")
        if safe != owner.lower():
            raise LightConfigError("user id is not a connection key")
        os.makedirs(self.path, mode=0o700, exist_ok=True)
        target = os.path.join(self.path, safe + ".json")
        payload = json.dumps(self.rows[owner], sort_keys=True)
        handle = tempfile.NamedTemporaryFile(
            "w",
            encoding="utf-8",
            dir=self.path,
            prefix=".user.",
            suffix=".tmp",
            delete=False,
        )
        tmp = handle.name
        try:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
            handle.close()
            os.chmod(tmp, 0o600)
            os.replace(tmp, target)
            os.chmod(target, 0o600)
        except Exception:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        finally:
            if not handle.closed:
                handle.close()

    def _write(self):
        directory = os.path.dirname(self.path) or "."
        os.makedirs(directory, mode=0o700, exist_ok=True)
        payload = json.dumps({"version": 1, "rows": self.rows}, sort_keys=True)
        handle = tempfile.NamedTemporaryFile(
            "w",
            encoding="utf-8",
            dir=directory,
            prefix=".light-swaps.",
            suffix=".tmp",
            delete=False,
        )
        tmp = handle.name
        try:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
            handle.close()
            os.chmod(tmp, 0o600)
            os.replace(tmp, self.path)
            os.chmod(self.path, 0o600)
        except Exception:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        finally:
            if not handle.closed:
                handle.close()
