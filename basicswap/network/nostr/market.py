"""Opt-in participant attestations for individual settled mainnet fills."""

import hashlib
import hmac
import json
import re
import time
from bisect import bisect_right
from collections import defaultdict
from threading import Lock
from typing import NamedTuple

from coincurve.keys import PrivateKey, PublicKeyXOnly

from basicswap.basicswap_util import BidStates, TxTypes
from basicswap.chainparams import Coins, chainparams, INTERNAL_WALLET_COINS
from basicswap.util import TemporaryError

KIND = 30078  # NIP-78 application-specific data
TOPIC = "basicswap-swap-complete-v2"
PARTICIPANT_TOPIC = "basicswap-swap-complete-v3"
PARTICIPANT_OFFER_VERSION = 9
HOUR = 3600
HISTORY = 7 * 24 * HOUR
QUOTES = {"BTC": Coins.BTC, "USDC_ARC": Coins.ARC, "XMR": Coins.XMR}
# Stable base precedence, independent of which participant reports the swap.
MARKETS = {
    coin: "XBT" if coin == Coins.BTCB2 else chainparams[coin]["ticker"]
    for coin in (Coins.BTCB2, Coins.BTC, Coins.ARC, Coins.XMR, Coins.ETH, Coins.LTC,
                 Coins.BCH, Coins.DCR, Coins.DOGE, Coins.DASH, Coins.FIRO,
                 Coins.NMC, Coins.PIVX, Coins.WOW, Coins.STABLE)
    if coin in chainparams and coin not in INTERNAL_WALLET_COINS
}


class Fill(NamedTuple):
    settled_at: int
    quote: str
    base_units: int
    quote_units: int
    maker_side: str | None = None
    base: str = "XBT"


def coordinate(fill_id: str, topic: str = TOPIC) -> str:
    return f"{topic}:mainnet:{fill_id}"


def participant_fills(cursor, since, until, after, taker_since, all_since=None):
    """Page by settlement time and bid ID, including ties at a page boundary."""
    # Only the original three markets ever used maker-only v2 reports.
    # New markets can always use a shared ID without changing offer protocols.
    legacy_market = """((o.coin_from=:xbt AND o.coin_to IN (:btc,:arc,:xmr))
                     OR (o.coin_to=:xbt AND o.coin_from IN (:btc,:arc,:xmr)))"""
    ids = tuple(map(int, MARKETS))
    rows = cursor.execute(
        f"""SELECT b.state_time, b.bid_id, o.coin_from, o.coin_to, o.bid_reversed,
                  b.amount, b.amount_to, o.protocol_version, o.was_sent, o.offer_id
           FROM bids b JOIN offers o ON o.offer_id=b.offer_id
           WHERE ((o.was_sent=1 AND b.was_received=1 AND COALESCE(b.was_sent,0)=0)
               OR (COALESCE(o.was_sent,0)=0 AND b.was_sent=1 AND COALESCE(b.was_received,0)=0
                   AND (o.protocol_version=:shared OR NOT {legacy_market})
                   AND b.state_time>=:taker_since))
             AND b.state=:done AND b.state_time>=:since AND b.state_time<:until
             AND (b.state_time,b.bid_id)>(:last_time,:last_bid)
             AND b.amount>0 AND b.amount_to>0
             AND ({legacy_market}
               OR (b.state_time>=:all_since AND o.coin_from<>o.coin_to
                   AND o.coin_from IN {ids} AND o.coin_to IN {ids}))
           ORDER BY b.state_time,b.bid_id LIMIT 8""",
        {
            "shared": PARTICIPANT_OFFER_VERSION,
            "taker_since": taker_since,
            "all_since": all_since if type(all_since) is int and all_since > 0 else None,
            "done": int(BidStates.SWAP_COMPLETED),
            "since": max(since, after[0]),
            "until": until,
            "last_time": after[0],
            "last_bid": after[1],
            "xbt": Coins.BTCB2,
            "btc": Coins.BTC,
            "arc": Coins.ARC,
            "xmr": Coins.XMR,
        },
    )
    for (
        stamp,
        bid_id,
        source,
        dest,
        reverse,
        amount,
        other,
        version,
        maker,
        offer_id,
    ) in rows:
        if reverse:
            amount, other = other, amount
        base_id = next(coin for coin in MARKETS if coin in (source, dest))
        if source == base_id:
            quote_id, base, quoted = dest, amount, other
        else:
            quote_id, base, quoted = source, other, amount
        fill = Fill(
            stamp,
            MARKETS[quote_id],
            base,
            quoted,
            "sell" if source == base_id else "buy",
            MARKETS[base_id],
        )
        role = (
            ("maker" if maker else "taker")
            if (version == PARTICIPANT_OFFER_VERSION
                or fill.base != "XBT" or fill.quote not in QUOTES)
            else None
        )
        yield bid_id, fill, role, offer_id


def make_report(
    key: bytes, bid_id: bytes, fill: Fill, reference=None, *, role=None, offer_id=None
) -> dict:
    if fill.maker_side not in ("buy", "sell"):
        raise ValueError("A report requires the maker side of the offer")
    if reference is not None and fill.base != "XBT":
        raise ValueError("XBT reference requires an XBT swap")
    topic = PARTICIPANT_TOPIC if role else TOPIC
    if role:
        if role not in ("maker", "taker") or len(bid_id) != 28 or len(offer_id) != 28:
            raise ValueError("Invalid participant report")
        # Both participants know the offer and bid IDs. Neither ID goes on the feed.
        shared = PrivateKey(
            hashlib.sha256(topic.encode() + b"/mainnet/" + offer_id + bid_id).digest()
        )
        fill_id = shared.public_key_xonly.format().hex()
    else:
        fill_id = hmac.digest(
            key, TOPIC.encode("ascii") + b"/mainnet/" + bid_id, "sha256"
        ).hex()
    event = {
        "kind": KIND,
        "created_at": fill.settled_at,
        "tags": [["d", coordinate(fill_id, topic)], ["t", topic]],
        "content": json.dumps(
            {
                "fill_id": fill_id,
                "settled_at": fill.settled_at,
                "pair": fill.base + "-" + fill.quote,
                ("xbt_units" if fill.base == "XBT" else "base_units"): fill.base_units,
                "quote_units": fill.quote_units,
                "maker_side": fill.maker_side,
                **({"reporter_role": role} if role else {}),
                **({"xbt_reference": reference} if reference is not None else {}),
            },
            separators=(",", ":"),
        ),
    }
    if role:
        from .client import eventID

        author = PrivateKey(key).public_key_xonly.format().hex()
        digest = eventID(author, fill.settled_at, KIND, event["tags"], event["content"])
        event["tags"].append(
            ["proof", shared.sign_schnorr(digest, aux_randomness=None).hex()]
        )
    return event


def report_scope(event, data):
    """Return the signer namespace for v2, or the shared namespace for v3."""
    fill_id = data["fill_id"]
    if "reporter_role" not in data:
        if event["tags"] == [["d", coordinate(fill_id)], ["t", TOPIC]]:
            return event["pubkey"]
    elif data["reporter_role"] in ("maker", "taker") and data.get("maker_side") in (
        "buy",
        "sell",
    ):
        from .client import eventID

        tags = event["tags"]
        if (
            len(tags) == 3
            and tags[:2]
            == [["d", coordinate(fill_id, PARTICIPANT_TOPIC)], ["t", PARTICIPANT_TOPIC]]
            and isinstance(tags[2], list)
            and len(tags[2]) == 2
            and tags[2][0] == "proof"
        ):
            digest = eventID(
                event["pubkey"], event["created_at"], KIND, tags[:2], event["content"]
            )
            if PublicKeyXOnly(bytes.fromhex(fill_id)).verify(
                bytes.fromhex(tags[2][1]), digest
            ):
                return ""
    raise ValueError("Invalid fill coordinate or proof")


def xbt_reference(cursor, bid_id, fill):
    # XMR is always chain B. Arc is always chain A. For BTC the offer
    # direction selects the script chain.
    chain_a = fill.quote == "XMR" or (
        fill.quote in ("BTC", "LTC") and fill.maker_side == "sell"
    )
    lock = TxTypes.XMR_SWAP_A_LOCK if chain_a else TxTypes.XMR_SWAP_B_LOCK
    spend = TxTypes.XMR_SWAP_A_LOCK_SPEND if chain_a else TxTypes.XMR_SWAP_B_LOCK_SPEND
    row = cursor.execute(
        """SELECT l.txid, l.vout, COALESCE(s.txid, l.spend_txid)
           FROM transactions l LEFT JOIN transactions s
           ON s.bid_id=l.bid_id AND s.tx_type=?
           WHERE l.bid_id=? AND l.tx_type=?""",
        (int(spend), bid_id, int(lock)),
    ).fetchone()
    if row:
        txid, vout, claim = row
        if (
            isinstance(txid, bytes)
            and len(txid) == 32
            and type(vout) is int
            and 0 <= vout < 2**32
            and isinstance(claim, bytes)
            and len(claim) == 32
        ):
            return {"txid": txid.hex(), "vout": vout, "spend": claim.hex()}


def preferred(candidate, current):
    # NIP-01 addressable events: newest time, then lowest event ID.
    if current is None:
        return True
    event_id, fill = candidate
    old_id, old_fill = current
    return (-fill.settled_at, event_id) < (-old_fill.settled_at, old_id)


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
        self.next_prune = 0

    def accept(self, event, verify, now):
        if event.get("pubkey") not in self.authors or event.get("kind") != KIND:
            return
        try:
            if len(event["content"]) > 512:
                return
            data = json.loads(event["content"])
            fill_id, stamp, pair = data["fill_id"], data["settled_at"], data["pair"]
            base, quoted = data["xbt_units"], data["quote_units"]
            if (
                not re.fullmatch(r"[0-9a-f]{64}", fill_id)
                or not isinstance(pair, str)
                or not pair.startswith("XBT-")
                or pair[4:] not in QUOTES
                or ("maker_side" in data and data["maker_side"] not in ("buy", "sell"))
                or type(stamp) is not int
                or not now - HISTORY <= stamp <= now
                or type(event["created_at"]) is not int
                or event["created_at"] != stamp
                or any(type(n) is not int or not 0 < n < 2**63 for n in (base, quoted))
                or not verify(event)
            ):
                return
            scope = report_scope(event, data)
        except (KeyError, TypeError, ValueError):
            return
        row = (event["id"], Fill(stamp, pair[4:], base, quoted, data.get("maker_side")))
        with self.lock:
            if now >= self.next_prune:
                self.rows = self._recent(now)
                self.next_prune = now + 60
            author_key = (scope, fill_id, event["pubkey"])
            current = self.rows.get(author_key)
            if preferred(row, current[:2] if current else None):
                self.rows[author_key] = (*row, data.get("reporter_role"))

    def _recent(self, now):
        return {k: v for k, v in self.rows.items() if v[1].settled_at >= now - HISTORY}

    def ranked_snapshot(self, now):
        with self.lock:
            rows = {}
            for (scope, fill_id, author), (eid, fill, role) in self._recent(
                now
            ).items():
                key = (scope, fill_id)
                rank = (role == "taker", author)
                if key not in rows or rank < rows[key][0]:
                    rows[key] = (rank, (eid, fill))
            return rows

    def snapshot(self, now):
        return {key: row for key, (_, row) in self.ranked_snapshot(now).items()}


def publish_reports(swap, now):
    """Queue eligible fills on one transport. A restart replays the same event IDs."""
    from .client import signEvent, verifyEvent

    client = next(
        (n["client"] for n in swap.active_networks if n["type"] == "nostr"), None
    )
    if swap.chain != "mainnet" or client is None or not client.numConnected():
        return
    cursor = swap.openDB()
    try:
        # Serialize enqueue with opt-out, which uses the same database lock.
        since = swap.settings.get("market_sided_fill_publish_from")
        if type(since) is not int or not 0 < since < now:
            return
        reference_since = swap.settings.get("market_xbt_reference_from")
        for bid_id, fill, role, offer_id in participant_fills(
            cursor,
            max(since, now - HISTORY),
            now,
            client.market_cursor,
            swap.settings.get("market_taker_from") or None,
            swap.settings.get("market_all_pairs_from"),
        ):
            reference = None
            if (fill.base == "XBT" and type(reference_since) is int
                    and 0 < reference_since <= fill.settled_at):
                reference = xbt_reference(cursor, bid_id, fill)
            key = client.privkey
            changes = swap.settings.get("market_per_swap_key_changes", [])
            # Keep old v2 replays in their original author namespace.
            legacy = swap.settings.get("market_legacy_rotation_from")
            rotate = role or (type(legacy) is int and 0 < legacy <= fill.settled_at)
            if rotate and bisect_right(changes, fill.settled_at) % 2:
                domain = b"v3" if role else b"v2"
                key = hmac.digest(
                    key, b"basicswap/report-key/" + domain + b"/mainnet/" + offer_id + bid_id, "sha256"
                )
            report = make_report(
                key, bid_id, fill, reference, role=role, offer_id=offer_id
            )
            event = signEvent(key, report)
            try:
                client.publishEvent(event)
            except TemporaryError:
                break  # Leave this fill for the next pass when the queue drains.
            client.market_cursor = (fill.settled_at, bid_id)
            client.market_reports.accept(event, verifyEvent, now)
    finally:
        swap.closeDB(cursor, commit=False)


def chart_history(swap, days, reference):
    """Insert a volume-weighted, chart-only composite at the close of each reported hour."""
    if not reference or swap.chain != "mainnet":
        return reference, 0
    now = int(time.time())
    reports = {}
    for net in swap.active_networks:
        if net["type"] == "nostr":
            for key, (rank, row) in (
                net["client"].market_reports.ranked_snapshot(now).items()
            ):
                previous = reports.get(key)
                if (
                    previous is None
                    or rank < previous[0]
                    or (rank == previous[0] and preferred(row, previous[1]))
                ):
                    reports[key] = (rank, row)
    reports = {key: row for key, (_, row) in reports.items()}
    if not reports:
        return reference, 0

    def series(points):
        return sorted((t, p) for t, p in points if p > 0)

    def prior(points, stamp, max_age):
        idx = bisect_right(points, (stamp, float("inf"))) - 1
        if idx >= 0 and stamp - points[idx][0] <= max_age:
            return points[idx][1]

    quotes = {QUOTES[fill.quote] for _, fill in reports.values()}
    fx = swap.lookupHistoricalData(sorted(quotes), days=days)
    fx = {coin: series(points) for coin, points in fx.items()}
    reference = series(reference)
    hourly = defaultdict(lambda: [0, 0.0])
    for _, fill in reports.values():
        close = (fill.settled_at // HOUR + 1) * HOUR
        if close > now or close < now - days * 86400:
            continue
        conversion = prior(
            fx.get(QUOTES[fill.quote], []), fill.settled_at * 1000, 86400000
        )
        if conversion is not None:
            hourly[close * 1000][0] += fill.base_units
            hourly[close * 1000][1] += (
                fill.quote_units * conversion / (10_000 if fill.quote == "XMR" else 1)
            )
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
