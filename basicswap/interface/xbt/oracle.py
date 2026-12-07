"""USD spot observations used by the Bitcoin Blake2b oracle."""

import json
import math
import time

NONKYC_USDT = "nonkyc.io/xbt-usdt"
NONKYC_BTC = "nonkyc.io/xbt-btc"
XBT_LIVE = "xbt.live"
XBT_SOURCES = (NONKYC_USDT, NONKYC_BTC, XBT_LIVE, "coinpaprika.com")


def positive(value):
    if isinstance(value, bool):
        raise TypeError("Expected a positive number")
    value = float(value)
    if not math.isfinite(value) or value <= 0:
        raise ValueError("Expected a positive number")
    return value


def fresh(timestamp_ms, oldest):
    return oldest <= positive(timestamp_ms) / 1000 <= time.time() + 60


def market_quote(read_url, source, oldest):
    if source == XBT_LIVE:
        data = json.loads(read_url("https://xbt.live/api/snapshot", timeout=5))
        if (
            not fresh(data["updated"], oldest)
            or data["priceSource"] != "NonKYC XBT/USDT"
        ):
            return None
        for venue in data["venues"]:
            if venue["venue"] == data["priceSource"]:
                return positive(data["price"]), positive(venue["volumeUsd"]), None
        return None

    quote = {NONKYC_USDT: "USDT", NONKYC_BTC: "BTC"}[source]
    data = json.loads(
        read_url(
            f"https://api.nonkyc.io/api/v2/market/getbysymbol/XBT_{quote}", timeout=5
        )
    )
    if (
        data["symbol"] != f"XBT/{quote}"
        or data["isActive"] is not True
        or data["isPaused"] is not False
        or data.get("apiExcluded")
        or not fresh(data["lastTradeAt"], oldest)
        or not fresh(data["updatedAt"], oldest)
    ):
        return None
    price = positive(data["lastPrice"]) * positive(data["secondaryUsdValue"])
    return positive(price), positive(data["volumeUsdNumber"]), None


def weighted_quote(rows):
    """Rows are (source, USD price, 24-hour USD volume)."""
    markets = {}
    for source, price, volume in rows:
        try:
            markets[source] = positive(price), positive(volume)
        except (ValueError, TypeError, OverflowError):
            continue
    if NONKYC_USDT in markets:
        markets.pop(XBT_LIVE, None)
    if not markets:
        return None
    total = sum(volume for _, volume in markets.values())
    price = sum(price * (volume / total) for price, volume in markets.values())
    if math.isfinite(total) and math.isfinite(price):
        return price, total
    return None
