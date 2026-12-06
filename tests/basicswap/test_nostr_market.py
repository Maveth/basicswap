import logging
import sqlite3
import time
from tests.basicswap.util.nostr_relay import MiniNostrRelay
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from basicswap.basicswap_util import BidStates
from basicswap.chainparams import Coins
from basicswap.network.nostr import market
from basicswap.network.nostr.client import NostrClient, signEvent

HOUR = 1800000000
NOW = HOUR + 3601


class TestMarketReports(unittest.TestCase):
    def setUp(self):
        self.client = NostrClient([], bytes.fromhex("01" * 32), logging.getLogger())
        self.client.market_reports = market.MarketReports([self.client.pubkey])

    def receive(self, quote, amounts):
        event = signEvent(self.client.privkey, market.make_report(HOUR, quote, amounts))
        self.client.receiveEvent("fixture", event)
        return event

    @patch("time.time", return_value=NOW)
    def test_relay_replay_and_chart(self, clock):
        event = self.receive("BTC", [100000000, 200000, 1])
        self.client.receiveEvent("second relay", event)
        self.receive("USDC_ARC", [100000000, 12000000000, 1])
        self.assertEqual(len(self.client.market_reports.snapshot(NOW)), 2)
        self.assertIsNone(self.client.queue_get())
        stamp = (HOUR + 3600) * 1000
        ref = [[stamp - 60000, 100], [stamp + 1000, 100]]
        net = {"type": "nostr", "client": self.client}
        fx = {Coins.BTC: [[stamp, 60000]], Coins.ARC: [[stamp, 1]]}
        swap = SimpleNamespace(
            chain="mainnet",
            active_networks=[net, net],
            lookupHistoricalData=lambda coins, days: fx,
            xbt_price_history=SimpleNamespace(nonkyc_hours=lambda: venue),
        )
        venue = {stamp: (100, 8)}
        points, count = market.chart_history(swap, 1, ref)
        self.assertEqual(count, 1)
        self.assertEqual(points[1], [stamp, 104, 120, 2, 8])
        venue[stamp] = (100, 2)
        self.assertEqual(market.chart_history(swap, 1, ref)[0][1][1], 110)
        venue[stamp] = (100, 0)
        self.assertEqual(market.chart_history(swap, 1, ref)[0][1][1], 120)
        venue.clear()
        self.assertEqual(market.chart_history(swap, 1, ref), (ref, 0))
        venue[stamp] = (100, 8)
        fx[Coins.BTC] = [[stamp + 1, 60000]]
        fx[Coins.ARC] = []
        self.assertEqual(market.chart_history(swap, 1, ref), (ref, 0))

    @patch("time.time", return_value=NOW)
    def test_bad_reports_ignored(self, clock):
        event = signEvent(
            self.client.privkey, market.make_report(HOUR, "BTC", [1, 2, 1])
        )
        self.client.receiveEvent("relay", dict(event, sig="00" * 64))
        self.client.receiveEvent("relay", dict(event, pubkey="00" * 32))
        self.receive("BTC", [True, 2, 1])
        self.assertFalse(self.client.market_reports.snapshot(NOW))
        self.assertEqual(
            self.client.getSubscriptionFilters()[1]["authors"], [self.client.pubkey]
        )

    def test_maker_to_subscriber_via_relay(self):
        relay = MiniNostrRelay()
        relay.start()
        self.addCleanup(relay.stop)

        def client(secret):
            c = NostrClient([relay.url()], bytes([secret]) * 32, logging.getLogger())
            self.addCleanup(c.stop)
            return c

        sender, reader = client(1), client(2)
        reader.market_reports = market.MarketReports([sender.pubkey])
        sender.start()
        sender.waitForConnected(sender.abort_event)
        hour = (int(time.time()) // 3600 - 1) * 3600
        event = signEvent(sender.privkey, market.make_report(hour, "BTC", [100, 5, 1]))
        sender.publishEvent(event)
        reader.start()
        for _ in range(160):
            if reader.market_reports.snapshot(time.time()):
                break
            time.sleep(0.05)
        self.assertEqual(
            reader.market_reports.snapshot(time.time())[(sender.pubkey, hour, "BTC")][
                1
            ],
            (100, 5, 1),
        )
        self.assertIsNone(reader.queue_get())

    def test_candle_units_and_closed_hours(self):
        from basicswap.util.xbt_history import closed_nonkyc_hours
        start = HOUR * 1000
        bar = {"time": start, "close": 140, "volume": 25.75}
        bars = [bar, dict(bar, time=start+3600000), dict(bar, time=start-1),
                dict(bar, time=start-3600000, volume=None),
                dict(bar, time=start-7200000, volume=-1)]
        self.assertEqual(closed_nonkyc_hours({"bars":bars}, NOW),
                         {start+3600000:(140,25.75)})

    def test_maker_amounts_and_exclusions(self):
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        db.executescript("""
          CREATE TABLE offers(offer_id,was_sent,coin_from,coin_to,bid_reversed);
          CREATE TABLE bids(offer_id,was_received,was_sent,state,state_time,amount,amount_to);
          INSERT INTO offers VALUES (1,1,23,2,0),(2,1,2,23,1),(3,0,23,2,0);
        """)
        done = int(BidStates.SWAP_COMPLETED)
        db.executemany(
            "INSERT INTO bids VALUES(?,?,?,?,?,?,?)",
            [
                (1, 1, 0, done, HOUR, 10, 1),
                (2, 1, 0, done, HOUR, 20, 2),
                (1, 1, 1, done, HOUR, 90, 9),
                (3, 0, 1, done, HOUR, 90, 9),
                (1, 1, 0, done, NOW, 90, 9),
                (1, 1, 0, int(BidStates.BID_ABANDONED), HOUR, 90, 9),
            ],
        )
        self.assertEqual(
            market.maker_totals(db, HOUR, HOUR + 3600), {(HOUR, "BTC"): [30, 3, 2]}
        )
        swap = SimpleNamespace(
            chain="mainnet",
            settings={},
            active_networks=[{"type": "nostr", "client": self.client}],
            openDB=db.cursor,
            closeDB=lambda cursor, commit: cursor.close(),
        )
        with patch.object(self.client, "numConnected", return_value=1):
            market.publish_reports(swap, NOW)
            self.assertFalse(self.client._pending_publishes)
            swap.settings["market_publish_from"] = HOUR + 1
            market.publish_reports(swap, NOW)
            self.assertFalse(self.client._pending_publishes)
            swap.settings["market_publish_from"] = HOUR
            market.publish_reports(swap, NOW)
            ids = set(self.client._pending_publishes)
            self.assertEqual(len(ids), 1)
            self.client.market_sent.clear()
            self.client._pending_publishes.clear()
            market.publish_reports(swap, NOW)
            self.assertEqual(set(self.client._pending_publishes), ids)
