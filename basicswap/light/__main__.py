# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

import argparse
import os
import sys
import threading
import time

from .config import LightConfigError, load_config_file
from .nostr_link import DEFAULT_RELAYS, forward_event, listen, probe
from .server import LightState, serve


def main(argv=None):
    parser = argparse.ArgumentParser(description="BasicSwap light relay. No wallets and no AMM.")
    parser.add_argument("config", help="path to the JSON config")
    args = parser.parse_args(argv)
    try:
        config = load_config_file(args.config)
    except (OSError, LightConfigError, ValueError) as exc:
        print(f"light relay: {exc}", file=sys.stderr)
        return 2
    if not config["nostr_relays"]:
        config["nostr_relays"] = list(DEFAULT_RELAYS)
    base = os.path.dirname(os.path.abspath(args.config))
    store_path = os.path.join(base, "light-users")
    session_path = os.path.join(base, "light-sessions.json")
    state = LightState(config, sender=forward_event, store_path=store_path, session_path=session_path)
    if not state.sessions_writable:
        print("light relay: the session file was left unchanged", file=sys.stderr)
    reached = False
    for url in config["nostr_relays"]:
        try:
            probe(url)
        except Exception as exc:
            print(f"bsx relay {url} did not answer: {exc}", file=sys.stderr)
            continue
        print(f"bsx relay {url} connected")
        reached = True
        break
    if not reached:
        print("light relay: no BSX relay answered", file=sys.stderr)
        return 2

    def _on_event(event):
        if not isinstance(event, dict):
            return
        if event.get("kind") != 4859 or not isinstance(event.get("content"), str):
            return
        if not isinstance(event.get("id"), str):
            return
        state.inbox.add(event["id"], event["content"])

    def _listen():
        while not state._stop.is_set():
            for url in config["nostr_relays"]:
                if state._stop.is_set():
                    return
                try:
                    listen(url, _on_event, state._stop)
                except Exception as exc:
                    print(f"bsx listen {url}: {exc}", file=sys.stderr)
                    time.sleep(2)

    threading.Thread(target=_listen, name="bsx-listen", daemon=True).start()
    httpd = serve(state)
    host, port = httpd.server_address[:2]
    print(f"light relay on {host}:{port}  wallets=off  amm=off")
    print(f"pairing code: {state.pair_code}")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        return 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
