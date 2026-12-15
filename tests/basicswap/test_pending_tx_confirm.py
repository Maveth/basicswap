#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

import unittest

from basicswap.wallet_manager import tx_is_confirmed


class TestPendingTxConfirmed(unittest.TestCase):
    def test_block_fields_count_as_confirmed(self):
        self.assertTrue(tx_is_confirmed({"confirmations": 7}))
        self.assertTrue(tx_is_confirmed({"height": 986200}))
        self.assertTrue(tx_is_confirmed({"blockhash": "ab" * 32}))

    def test_mempool_and_failed_lookups_stay_pending(self):
        self.assertFalse(tx_is_confirmed(None))
        self.assertFalse(tx_is_confirmed("rawhex"))
        self.assertFalse(tx_is_confirmed({}))
        self.assertFalse(tx_is_confirmed({"confirmations": 0, "height": 0}))
        self.assertFalse(tx_is_confirmed({"blockhash": "abc"}))
        self.assertFalse(tx_is_confirmed({"confirmations": "nope"}))


if __name__ == "__main__":
    unittest.main()
