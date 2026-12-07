import json
import sqlite3
import time
import unittest
from unittest.mock import Mock

from basicswap.basicswap import BasicSwap
from basicswap.chainparams import Coins, Fiat
from basicswap.interface.xbt.oracle import (
    NONKYC_BTC,
    NONKYC_USDT,
    XBT_LIVE,
    market_quote,
)


class TestXbtOracle(unittest.TestCase):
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

    def test_selection_applies_to_default_rate_and_volume(self):
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        db.executescript(
            "CREATE TABLE coinrates(currency_from,currency_to,source,rate,last_updated);"
            "CREATE TABLE coinvolume(coin_id,source,volume_24h,last_updated);"
        )
        client = Mock(spec=BasicSwap)
        client.openDB.side_effect = db.cursor
        client.closeDB.side_effect = lambda cursor, commit: cursor.close()
        client._xbtUsdQuote.side_effect = lambda ttl: BasicSwap._xbtUsdQuote(
            client, ttl
        )
        enabled = {NONKYC_USDT, NONKYC_BTC, XBT_LIVE, "coinpaprika.com"}
        client.isRateSourceEnabled.side_effect = enabled.__contains__
        now = int(time.time())
        for source, price, vol in [
            (NONKYC_USDT, 100, 100),
            (NONKYC_BTC, 120, 50),
            (XBT_LIVE, 90, 100),
            ("coinpaprika.com", 110, 50),
        ]:
            db.execute(
                "INSERT INTO coinrates VALUES (?,?,?,?,?)",
                (int(Coins.XBT), int(Fiat.USD), source, price, now),
            )
            db.execute(
                "INSERT INTO coinvolume VALUES (?,?,?,?)",
                (int(Coins.XBT), source, vol, now),
            )

        def price():
            return BasicSwap.lookupFiatRates(client, [Coins.XBT]).get(Coins.XBT)

        self.assertEqual(price(), 107.5)
        self.assertEqual(
            BasicSwap.lookupVolume(client, [Coins.XBT])[Coins.XBT]["volume_24h"], 200
        )
        enabled.remove(NONKYC_USDT)
        self.assertEqual(price(), 102.5)
        enabled.clear()
        self.assertIsNone(price())
        enabled.add(XBT_LIVE)
        self.assertEqual(price(), 90)
        db.execute("UPDATE coinrates SET last_updated = 0")
        self.assertIsNone(price())
