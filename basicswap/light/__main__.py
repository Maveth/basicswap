# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

import argparse
import sys

from .config import LightConfigError, load_config_file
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
    state = LightState(config)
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
