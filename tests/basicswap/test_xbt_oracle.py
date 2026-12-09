import json
import time
import unittest

from basicswap.interface.btcb2.oracle import (
    NONKYC_BTC,
    NONKYC_USDT,
    XBT_LIVE,
    market_quote,
)


class TestXbtOracle(unittest.TestCase):
    def test_xbt_source_priority_and_opt_out(self):
        from basicswap.basicswap import BasicSwap

        client = object.__new__(BasicSwap)
        client.settings = {}
        sources = [key for key, _, enabled in client.getRateSources() if enabled]
        self.assertLess(sources.index(XBT_LIVE), sources.index(NONKYC_USDT))
        self.assertEqual(client.nextRateSource(XBT_LIVE), NONKYC_USDT)
        client.settings["rate_sources"] = {NONKYC_USDT: False, XBT_LIVE: False}
        self.assertEqual(client.nextRateSource(XBT_LIVE), NONKYC_BTC)
        self.assertFalse(client.isRateSourceEnabled(XBT_LIVE))

    def test_normalize_markets(self):
        now = time.time()
        for source, ticker, price, usd in (
            (NONKYC_BTC, "BTC", "0.002", "50000"),
            (NONKYC_USDT, "USDT", "101", "0.99"),
        ):
            data = {
                "symbol": "XBT/" + ticker,
                "isActive": True,
                "isPaused": False,
                "lastTradeAt": now * 1000,
                "updatedAt": now * 1000,
                "lastPrice": price,
                "secondaryUsdValue": usd,
                "volumeUsdNumber": 300,
            }
            read = lambda *a, data=data, **kw: json.dumps(data)
            self.assertEqual(
                market_quote(read, source, now - 900),
                (float(price) * float(usd), 300, None),
            )
            data["lastTradeAt"] -= 901000
            self.assertIsNone(market_quote(read, source, now - 900))

    def test_mirrored_source(self):
        now = time.time()
        data = {
            "updated": now * 1000,
            "price": 101,
            "priceSource": "NonKYC XBT/USDT",
            "venues": [{"venue": "NonKYC XBT/USDT", "volumeUsd": 200}],
        }
        read = lambda *a, data=data, **kw: json.dumps(data)
        self.assertEqual(market_quote(read, XBT_LIVE, now - 900), (101, 200, None))
        data["priceSource"] = "Neoxa XBT/USDC"
        self.assertIsNone(market_quote(read, XBT_LIVE, now - 900))
