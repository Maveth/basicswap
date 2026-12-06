"""Public, maker-reported hourly executions. No swap identifiers leave the node."""

import json
import time
from bisect import bisect_right
from collections import defaultdict
from threading import Lock

from basicswap.basicswap_util import BidStates
from basicswap.chainparams import Coins

KIND = 30078  # NIP-78 application-specific data
TOPIC = "basicswap-market-v1"
HOUR = 3600
HISTORY = 7 * 24 * HOUR
QUOTES = {"BTC": Coins.BTC, "USDC_ARC": Coins.ARC}


def coordinate(hour, quote):
    return f"{TOPIC}:mainnet:XBT-{quote}:{hour}"


def maker_totals(cursor, since, until):
    rows = cursor.execute(
        """SELECT b.state_time, o.coin_from, o.coin_to, o.bid_reversed,
                  b.amount, b.amount_to
           FROM bids b JOIN offers o ON o.offer_id=b.offer_id
           WHERE o.was_sent=1 AND b.was_received=1 AND COALESCE(b.was_sent,0)=0
             AND b.state=? AND b.state_time>=? AND b.state_time<?
             AND (o.coin_from=? OR o.coin_to=?)""",
        (int(BidStates.SWAP_COMPLETED), since, until, int(Coins.XBT), int(Coins.XBT)),
    )
    totals = {}
    for stamp, source, dest, reverse, amount, other in rows:
        quote_id = dest if source == Coins.XBT else source
        if (
            quote_id not in QUOTES.values()
            or not amount
            or not other
            or min(amount, other) <= 0
        ):
            continue
        quote = "BTC" if quote_id == Coins.BTC else "USDC_ARC"
        if reverse:
            amount, other = other, amount
        base, quoted = (amount, other) if source == Coins.XBT else (other, amount)
        row = totals.setdefault((stamp // HOUR * HOUR, quote), [0, 0, 0])
        row[0] += base
        row[1] += quoted
        row[2] += 1
    return totals


def make_report(hour, quote, amounts):
    return {
        "kind": KIND,
        "created_at": hour + HOUR,
        "tags": [["d", coordinate(hour, quote)], ["t", TOPIC]],
        "content": json.dumps(
            dict(
                hour=hour,
                quote=quote,
                xbt_units=amounts[0],
                quote_units=amounts[1],
                fills=amounts[2],
            ),
            separators=(",", ":"),
        ),
    }


class MarketReports:
    def __init__(self, authors):
        if (
            not isinstance(authors, list)
            or len(authors) > 16
            or any(
                not isinstance(key, str)
                or len(key) != 64
                or any(c not in "0123456789abcdef" for c in key)
                for key in authors
            )
        ):
            raise ValueError("market_authors must contain at most 16 hex public keys")
        self.authors = frozenset(authors)
        self.rows = {}
        self.lock = Lock()

    def accept(self, event, verify, now):
        if event.get("pubkey") not in self.authors or event.get("kind") != KIND:
            return
        try:
            if len(event["content"]) > 512:
                return
            data = json.loads(event["content"])
            hour, quote = data["hour"], data["quote"]
            values = tuple(data[k] for k in ("xbt_units", "quote_units", "fills"))
            if (
                type(hour) is not int
                or hour % HOUR
                or not now - HISTORY <= hour <= now - HOUR
                or quote not in QUOTES
                or event["created_at"] != hour + HOUR
                or event["tags"] != [["d", coordinate(hour, quote)], ["t", TOPIC]]
                or any(type(n) is not int or not 0 < n < 2**63 for n in values)
                or not verify(event)
            ):
                return
        except (KeyError, TypeError, ValueError):
            return
        key = (event["pubkey"], hour, quote)
        with self.lock:
            # NIP-01 tie break for equal creation times.
            old = self.rows.get(key)
            if old and old[0] <= event["id"]:
                return
            self.rows = {k: v for k, v in self.rows.items() if k[1] >= now - HISTORY}
            self.rows[key] = (event["id"], values)

    def snapshot(self, now):
        with self.lock:
            return {k: v for k, v in self.rows.items() if k[1] >= now - HISTORY}


def publish_reports(swap, now):
    """Only one transport publishes for this maker, even with multiple relay configs."""
    since = swap.settings.get("market_publish_from")
    if swap.chain != "mainnet" or type(since) is not int or since <= 0 or since > now:
        return
    client = next(
        (n["client"] for n in swap.active_networks if n["type"] == "nostr"), None
    )
    if client is None or not client.numConnected():
        return
    floor = ((max(now - HISTORY, since) + HOUR - 1) // HOUR) * HOUR
    cursor = swap.openDB()
    try:
        totals = maker_totals(cursor, floor, now // HOUR * HOUR)
    finally:
        swap.closeDB(cursor, commit=False)
    from .client import signEvent, verifyEvent

    client.market_sent = {key for key in client.market_sent if key[0] >= now - HISTORY}
    for key in sorted(totals.keys() - client.market_sent, reverse=True)[:4]:
        event = signEvent(client.privkey, make_report(*key, totals[key]))
        client.publishEvent(event)
        client.market_sent.add(key)
        client.market_reports.accept(event, verifyEvent, now)


def chart_history(swap, days, reference):
    """Insert a volume-weighted, chart-only composite at the close of each reported hour."""
    if not reference or swap.chain != "mainnet":
        return reference, 0
    now = int(time.time())
    reports = {}
    for net in swap.active_networks:
        if net["type"] == "nostr":
            for key, row in net["client"].market_reports.snapshot(now).items():
                if key not in reports or row[0] < reports[key][0]:
                    reports[key] = row
    if not reports:
        return reference, 0

    def series(points):
        return sorted((t, p) for t, p in points if p > 0)

    def prior(points, stamp, max_age):
        idx = bisect_right(points, (stamp, float("inf"))) - 1
        if idx >= 0 and stamp - points[idx][0] <= max_age:
            return points[idx][1]

    quotes = {QUOTES[key[2]] for key in reports}
    fx = swap.lookupHistoricalData(sorted(quotes), days=days)
    fx = {coin: series(points) for coin, points in fx.items()}
    reference = series(reference)
    hourly = defaultdict(lambda: [0, 0.0])
    for (_, hour, quote), (_, (base, amount, _)) in reports.items():
        stamp = (hour + HOUR) * 1000
        if stamp < (now - days * 86400) * 1000:
            continue
        conversion = prior(fx.get(QUOTES[quote], []), stamp, 86400000)
        if conversion is not None:
            hourly[stamp][0] += base
            hourly[stamp][1] += amount * conversion
    combined = dict(reference)
    details = {}
    venue_hours = swap.xbt_price_history.nonkyc_hours() if hourly else {}
    for stamp, (units, usd_units) in hourly.items():
        if stamp not in venue_hours:
            continue
        venue_price, venue_volume = venue_hours[stamp]
        swap_volume = units / 100_000_000
        vwap = usd_units / units
        weight = swap_volume / (swap_volume + venue_volume)
        combined[stamp] = vwap * weight + venue_price * (1.0 - weight)
        details[stamp] = (vwap, swap_volume, venue_volume)
    return [
        ([t, p, *details[t]] if t in details else [t, p])
        for t, p in sorted(combined.items())
    ], len(details)
