# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

"""Server side of a paired signer.

The swap files stay public. This file holds the server channel key so a
restart can open the same pipe. It is mode 600 and is not a user record.
"""

import json
import os
import tempfile


def load_sessions(path):
    """Return the signer map, or None when the file must be left unchanged."""
    if not path or not os.path.isfile(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, json.JSONDecodeError, UnicodeError):
        return None
    if not isinstance(data, dict):
        return None
    signers = data.get("signers")
    if not isinstance(signers, dict):
        return None
    return signers


def write_sessions(path, signers):
    directory = os.path.dirname(path) or "."
    os.makedirs(directory, mode=0o700, exist_ok=True)
    payload = json.dumps({"version": 1, "signers": signers}, sort_keys=True)
    handle = tempfile.NamedTemporaryFile(
        "w",
        encoding="utf-8",
        dir=directory,
        prefix=".light-sessions.",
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
        os.replace(tmp, path)
        os.chmod(path, 0o600)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    finally:
        if not handle.closed:
            handle.close()
