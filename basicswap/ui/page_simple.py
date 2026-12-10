from urllib.parse import parse_qs, urlparse

from basicswap.basicswap_util import strBidState
from basicswap.chainparams import INTERNAL_WALLET_COINS
from basicswap.ui.page_offers import format_timestamp
from basicswap.ui.page_wallet import format_wallet_data


def _shown(ci) -> str:
    if hasattr(ci, "display_ticker"):
        return ci.display_ticker()
    return ci.ticker()


def _query(handler) -> dict:
    parsed = urlparse(getattr(handler, "path", "") or "")
    return {key: values[0] for key, values in parse_qs(parsed.query).items() if values}


def _wallets(swap_client) -> list:
    swap_client.updateWalletsInfo()
    cached = swap_client.getCachedWalletsInfo()
    rows = []
    seen = set()
    for coin_id in sorted(cached.keys(), key=str):
        if coin_id in INTERNAL_WALLET_COINS:
            continue
        info = cached[coin_id]
        if not isinstance(info, dict) or "error" in info or "no_data" in info:
            continue
        try:
            ci = swap_client.ci(coin_id)
            row = format_wallet_data(swap_client, ci, info)
        except Exception:
            continue
        if row.get("cid") in seen:
            continue
        seen.add(row.get("cid"))
        rows.append(row)

    def rank(row):
        symbol = str(row.get("symbol") or row.get("ticker") or "")
        order = {"XBT": 0, "BTCB2": 0, "BTC": 1, "XMR": 2, "USDC": 3}
        return (order.get(symbol, 9), symbol)

    rows.sort(key=rank)
    return rows


def _active_trades(swap_client) -> list:
    rows = swap_client.listBids(
        sent=None,
        filters={
            "with_available_or_active": True,
            "sort_by": "created_at",
            "sort_dir": "desc",
            "limit": 20,
        },
    )
    trades = []
    for row in rows:
        try:
            ci_from = swap_client.ci(row[9])
            ci_to = swap_client.ci(row[14])
            amount_to = row[13]
            if amount_to is None and row[10] is not None:
                amount_to = (row[4] * row[10]) // ci_from.COIN()
            trades.append(
                {
                    "when": format_timestamp(row[0], with_ago=True),
                    "bid_id": row[2].hex(),
                    "state": strBidState(row[5]),
                    "give": f"{ci_from.format_amount(row[4])} {_shown(ci_from)}",
                    "receive": f"{ci_to.format_amount(amount_to or 0)} {_shown(ci_to)}",
                }
            )
        except Exception:
            continue
    return trades


def _book(swap_client, base: str, quote: str) -> dict:
    offers = swap_client.listOffers(False, {})
    asks = []
    bids = []
    pairs = []
    seen_pairs = set()
    for offer in offers:
        try:
            ci_from = swap_client.ci(offer.coin_from)
            ci_to = swap_client.ci(offer.coin_to)
        except Exception:
            continue
        left = _shown(ci_from)
        right = _shown(ci_to)
        pair = (left, right)
        if pair not in seen_pairs:
            seen_pairs.add(pair)
            pairs.append(pair)
        if offer.expire_at <= swap_client.getTime():
            continue
        amount_to = offer.amount_to
        if amount_to is None:
            amount_to = (offer.amount_from * offer.rate) // ci_from.COIN()
        item = {
            "amount": ci_from.format_amount(offer.amount_from),
            "total": ci_to.format_amount(amount_to),
            "rate": ci_to.format_amount(offer.rate),
            "rate_value": int(offer.rate or 0),
            "from": left,
            "to": right,
            "own": bool(offer.was_sent),
        }
        if left == base and right == quote:
            asks.append(item)
        elif left == quote and right == base:
            bids.append(item)
    asks.sort(key=lambda item: item["rate_value"])
    bids.sort(key=lambda item: item["rate_value"], reverse=True)
    if not base and pairs:
        base, quote = pairs[0]
        return _book(swap_client, base, quote)
    return {
        "base": base,
        "quote": quote,
        "pairs": pairs,
        "asks": asks[:25],
        "bids": bids[:25],
        "best_ask": asks[0]["rate"] if asks else "",
        "best_bid": bids[0]["rate"] if bids else "",
    }


def page_simple(self, url_split, post_string):
    swap_client = self.server.swap_client
    swap_client.checkSystemStatus()
    summary = swap_client.getSummary()
    messages = []
    form = {}
    if post_string:
        try:
            form = {
                key: values[0]
                for key, values in parse_qs(post_string.decode("utf-8")).items()
                if values
            }
        except Exception:
            form = {}
    if form.get("dismiss"):
        self.send_response(302)
        self.send_header("Location", "/simple")
        self.end_headers()
        return bytes()
    if form.get("approve"):
        messages.append(
            "The website link is not connected yet. Nothing was sent."
        )

    query = form if form.get("approve") else _query(self)
    request = None
    if query.get("pair") and query.get("side") and query.get("amount"):
        request = {
            "pair": query.get("pair"),
            "side": query.get("side"),
            "amount": query.get("amount"),
            "slip": query.get("slip") or "2",
        }
    pair = (query.get("book") or "XBT-BTC").split("-", 1)
    base = pair[0] if pair else "XBT"
    quote = pair[1] if len(pair) > 1 else "BTC"
    template = self.server.env.get_template("simple.html")
    return self.render_template(
        template,
        {
            "summary": summary,
            "messages": messages,
            "wallets": _wallets(swap_client),
            "trades": _active_trades(swap_client),
            "book": _book(swap_client, base, quote),
            "request": request,
        },
    )
