# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

"""A BasicSwap relay that holds no wallets and does not run an AMM.

The browser extension holds the keys and approves each signature. This
process checks transactions against a local node or a public Electrum
server, and forwards events the signer has already signed.
"""
