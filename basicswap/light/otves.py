# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

"""Call Connor's adaptor-signature functions in the node that already has them.

The private key is used for that one call and is not written to the swap record.
"""

import json
import subprocess

from .config import LightConfigError

_SSH = [
    "ssh",
    "-i",
    "/home/truenas_admin/.ssh/id_ed25519_bip110lab",
    "-o",
    "StrictHostKeyChecking=accept-new",
    "truenas_admin@192.168.0.143",
]


def call_otves(request: dict) -> dict:
    subprocess.run(
        [
            "scp",
            "-i",
            "/home/truenas_admin/.ssh/id_ed25519_bip110lab",
            "-o",
            "StrictHostKeyChecking=accept-new",
            "/mnt/Apps/src/basicswap-light/basicswap/light/otves_helper.py",
            "truenas_admin@192.168.0.143:/tmp/otves_helper.py",
        ],
        check=True,
        capture_output=True,
        timeout=20,
    )
    subprocess.run(
        _SSH + ["sudo -n docker cp /tmp/otves_helper.py paperclip-basicswap-basicswap-1:/tmp/otves_helper.py"],
        check=True,
        capture_output=True,
        timeout=20,
    )
    proc = subprocess.run(
        _SSH + ["sudo -n docker exec -i paperclip-basicswap-basicswap-1 python3 /tmp/otves_helper.py"],
        input=json.dumps(request).encode("utf-8"),
        capture_output=True,
        timeout=40,
    )
    text = proc.stdout.decode("utf-8", "replace").strip()
    if not text:
        raise LightConfigError(proc.stderr.decode("utf-8", "replace")[-300:] or "adaptor call failed")
    try:
        result = json.loads(text.splitlines()[-1])
    except ValueError as exc:
        raise LightConfigError("adaptor call returned no JSON") from exc
    if not result.get("ok"):
        raise LightConfigError(result.get("error") or "adaptor call failed")
    return result
