# Chart completed BasicSwap swaps from Nostr

Build a collector directly from public Nostr relays. No BasicSwap wallet, signing key or access to another site's tracker is required. Each report describes one completed fill. Open offers and price estimates are separate data.

| What you want | What to include |
| --- | --- |
| Reported trades for any pair | Valid signed reports, counted once per fill |
| XBT price and volume with stronger evidence | Only fills with a [confirmed XBT amount match](#filter-for-confirmed-xbt-amount-matches) |
| A pair without XBT | Reported fills. Mark XBT verification as not applicable |
| A current estimate when trading is sparse | A fresh, separately labeled oracle rate. Keep it out of trade history |

## Quick start

1. **Subscribe.** Open a WebSocket to a relay used by participating BasicSwap nodes. Examples include `wss://relay.primal.net`, `wss://nos.lol` and `wss://nostr.mom`. Send this Nostr subscription on each connection. For a rolling backfill, add `since` set to the current Unix second minus 604800.

   ```json
   ["REQ","swap-fills",{"kinds":[30078],"#t":["basicswap-swap-complete-v2","basicswap-swap-complete-v3"]}]
   ```

2. **Verify** stored and live `EVENT` messages. Continue listening after `EOSE` (end of stored events). Leave out `authors` to discover participants using per-swap keys. Verify the event and v3 proof before accepting its contents.
3. **Decode and reconcile** the pair, amounts and maker side. Both participants can report the same swap. [Deduplicate](#verify-signatures-and-count-each-fill-once) across authors and relays before counting volume.
4. **Choose the evidence policy per pair.** For an XBT matched series, check the referenced output and spend using an XBT mainnet node or explorer. For other markets, use the reported series. Nostr has no relay filter for amount matches.
5. **Aggregate** eligible fills by pair and settlement time. Rebuild affected candles when evidence or the canonical report changes.

Persist history across restarts. On reconnect, overlap the previous seven days to catch late deliveries. Page busy backfills by time and, if necessary, by author. Overlap the boundary second. Flag incomplete coverage when a relay caps even a one-second query or is unreachable.

## Markets and direction

The six-asset integration covers 14 markets. Use the following strings exactly as they appear in `content.pair`. Both directions use the same key. For example, an offer to sell XMR for BTC produces `BTC-XMR` with `maker_side` set to `buy`.

| Base | Pair keys | Base amount | XBT check |
| --- | --- | --- | --- |
| XBT | `XBT-BTC`, `XBT-USDC_ARC`, `XBT-XMR`, `XBT-ETH`, `XBT-LTC` | `xbt_units` | Optional |
| BTC | `BTC-USDC_ARC`, `BTC-XMR`, `BTC-ETH`, `BTC-LTC` | `base_units` | N/A |
| USDC on Arc | `USDC_ARC-XMR`, `USDC_ARC-LTC` | `base_units` | N/A |
| XMR | `XMR-ETH`, `XMR-LTC` | `base_units` | N/A |
| ETH | `ETH-LTC` | `base_units` | N/A |

`XBT` means Bitcoin Blake2b, called `BTCB2` internally. `BTC` means Bitcoin. Display `USDC_ARC` as USDC (Arc). The two EVM assets do not form a supported market with each other. Pair keys use tickers, so collectors do not need numeric coin IDs.

For other assets supported by the [publisher](../basicswap/network/nostr/market.py), the first ticker in this precedence list becomes the base. Only accept markets your collector supports. Precedence alone does not establish tradability.

`XBT BTC USDC_ARC XMR ETH LTC BCH DCR DOGE DASH FIRO NMC PIVX WOW USDT0_STABLE`

**Coverage on upgrades.** New mainnet installs enable all-pair reporting. Older installations retain their preferences. With expanded reporting off, the eligible pairs are `XBT-BTC`, `XBT-USDC_ARC` and `XBT-XMR`. Enabling it covers future settlements only. See [reporting settings](nostr-market.md).

## Decode a report

The signed envelope carries `content` as a JSON string. The two examples below show decoded values for arithmetic tests. They are not signed events.

### BTC for XMR

```json
{
  "fill_id": "89abcdef0123456789abcdef0123456789abcdef0123456789abcdef01234567",
  "settled_at": 1800000010,
  "pair": "BTC-XMR",
  "base_units": 1000000,
  "quote_units": 1300000000000,
  "maker_side": "buy",
  "reporter_role": "maker"
}
```

The maker bought 0.01 BTC for 1.3 XMR. The price is **130 XMR per BTC**. An agreeing taker report adds no volume. An XBT-only filter would incorrectly hide this market.

### XBT reports

```json
{
  "fill_id": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "settled_at": 1800000010,
  "pair": "XBT-BTC",
  "xbt_units": 200000000,
  "quote_units": 400000,
  "maker_side": "sell",
  "reporter_role": "taker"
}
```

| Field | Meaning |
| --- | --- |
| `settled_at` | Participant's completion time in Unix seconds UTC. Must equal the envelope's `created_at`. The rate may have been agreed earlier. |
| `fill_id` | 64 lowercase hex characters. Both v3 participants derive the same ID for one fill. |
| `pair` | Canonical `BASE-QUOTE` key from the market table. |
| `xbt_units` or `base_units` | Exactly one base field, selected by the pair. |
| `quote_units` | Amount of the second asset. Both amounts must be positive integers below 2⁶³. |
| `maker_side` | `sell` if the maker supplied the base, `buy` if the maker received it. Older v2 records can omit this field. |
| `reporter_role` | v3 requires `maker` or `taker`. v2 is maker-only and omits this field. |
| `xbt_reference` | Optional object with lock transaction ID `txid`, zero-based output index `vout` and spending transaction ID `spend`. Each transaction ID is 64 lowercase hex characters. |

The example records **2 XBT for 0.004 BTC**, or **0.002 BTC per XBT**. Its signature would attest to the participant's report. Without a reference from either agreeing participant, the fill is eligible only for the reported series. To share references for future trades, a participant enables **Include XBT transaction IDs for amount matching** in the reporting settings. This publicly links their Nostr identity to transactions whose addresses can be looked up. [Reporting settings](nostr-market.md)

### Convert amounts to a price

Use BasicSwap units, including for EVM assets. XMR uses 12 decimals and WOW uses 11. The other listed assets use 8, including ETH and USDC on Arc. In JavaScript, parse integers losslessly before arithmetic. The example assumes a verified, supported pair.

```python
from fractions import Fraction

def amounts_and_price(fill):
    base, quote = fill["pair"].split("-")
    is_xbt = base == "XBT"
    if ("base_units" if is_xbt else "xbt_units") in fill:
        raise ValueError("Unexpected base field")
    if not is_xbt and "xbt_reference" in fill:
        raise ValueError("Unexpected XBT reference")
    a = fill["xbt_units" if is_xbt else "base_units"]
    b = fill["quote_units"]
    if any(type(n) is not int or not 0 < n < 2**63 for n in (a, b)):
        raise ValueError("Invalid units")
    decimals = {"XMR": 12, "WOW": 11}
    size = Fraction(a, 10**decimals.get(base, 8))
    cost = Fraction(b, 10**decimals.get(quote, 8))
    return size, cost, cost / size
```

To display the reverse market, exchange the amounts and invert each price **before** aggregation. Flip the displayed maker side too. Keep the original signed report and deduplication key unchanged.

## Verify signatures and count each fill once

- Verify the canonical Nostr event ID and Schnorr signature. Require kind `30078`, the expected mainnet coordinate and valid field types. The BasicSwap reader accepts settlements within the trailing seven days and rejects future timestamps.
- **v2** applies to maker-only reports on the original three markets. Require exactly `[["d","basicswap-swap-complete-v2:mainnet:<fill_id>"],["t","basicswap-swap-complete-v2"]]`. The chart key is **(author, fill_id)**.
- **v3** covers the additional markets and compatible offers on the original three. Use the same two tags with `v3` in both strings, followed by `["proof","<128 hex digits>"]`. Verify this BIP340 signature with the x-only public key in `fill_id`. Its message is the NIP-01 event digest computed with **only the first two tags**, the original author, timestamp, kind and exact signed content string. Verify the outer event signature with **all three tags**. The proof establishes knowledge of a key derived from the offer and bid identifiers. The chart key is **fill_id across authors and relays**. [Publisher implementation](../basicswap/network/nostr/market.py)
- Store reports by topic, author and fill ID. Within that coordinate, keep the newest `created_at`, breaking ties by the lowest event ID. For a v3 fill, prefer the maker's settlement time, breaking reporter ties by public key. A taker can supply the only report. Carry a match from either participant only when the canonical pair, both amounts and maker side agree. Record disagreements for inspection.
- Relay replays and agreeing maker/taker reports add zero extra volume. Distinct fills may have identical amounts and times. Keep historical v1 hourly totals separate from per-fill events during overlapping periods. [Nostr event rules](https://github.com/nostr-protocol/nips/blob/master/01.md)

## Filter for confirmed XBT amount matches

**Why use this for pricing?** Anyone can sign a report claiming a large fill. Checking the XBT amount against a confirmed spend makes invented or mistyped XBT volume harder to pass off as real. The trade-off is coverage. Participants can keep references private, and valid spends take time to confirm. Publish the matched and reported counts side by side so readers can see that difference.

For each signed reference, fetch `GET /api/tx/<spend>` from an XBT Esplora-compatible source such as `https://mempool.guide`, or read the equivalent data from your own XBT node. Use integer satoshis. The following predicate takes a validated report and the fetched spend JSON. It tests one reference; then apply the reuse and freshness rules below.

```python
def confirmed_xbt_amount_match(fill, spend):
    ref = fill.get("xbt_reference")
    if not ref or not spend or spend.get("txid") != ref["spend"]:
        return False
    inputs = [i for i in spend.get("vin", [])
              if (i.get("txid"), i.get("vout")) == (ref["txid"], ref["vout"])]
    if len(inputs) != 1 or (inputs[0].get("prevout") or {}).get("value") != fill["xbt_units"]:
        return False
    status = spend.get("status") or {}
    block_time = status.get("block_time")
    return (status.get("confirmed") is True and type(block_time) is int
            and fill["settled_at"] - 86400 <= block_time <= fill["settled_at"] + 7200)
```

The measured value is the **lock output consumed by the spend**. If your node omits input prevouts, fetch the lock transaction and read the referenced output. Compare its full value before fees. The example accepts a spending block timestamp from **24 hours before through 2 hours after** the reported settlement, inclusive.

| Evidence | Include in matched chart? |
| --- | --- |
| Exact outpoint and amount, confirmed spend within the window, fresh check, unique use | Yes. Count the canonical fill once. |
| Confirmed lock, but spend unconfirmed or missing | Pending. Retry after confirmation. |
| No reference, unavailable chain data or stale check | Exclude until evidence is available. |
| Wrong output, wrong amount or spending block outside the window | Exclude. Preserve the reason. |
| Same checked outpoint claimed by different canonical fills | Exclude competing matches across pairs and authors. |

Recheck evidence so a reorganization or conflict can remove a prior match. For example, recheck matches after 15 minutes, retry pending checks after two minutes and expire checks older than an hour. Rebuild affected candles when eligibility changes.

The check establishes that an XBT output of the reported size was spent near settlement. A refund, unrelated payment or self-trade can still satisfy it. The quote amount remains participant-reported. Label the series **XBT amount matched**. A match alone cannot establish the execution price or prove both swap legs settled.

## Make candles and a USD composite

1. Group by canonical pair and evidence policy. Order by `(settled_at, author, fill_id)`. For each fill, use the normalized amounts above to calculate quote coins per base coin.
2. Bucket UTC seconds with `start = settled_at // interval * interval`. Each bucket includes its start and excludes its end. Take the first, highest, lowest and last price for OHLC. Sum the two volumes separately. **VWAP = total quote coins / total base coins.** Empty intervals have zero observed volume and no observed price.
3. For USD candles, convert each quote amount using the latest suitable quote/USD rate available at or before settlement. Divide by the fill's base amount. Include only priced fills in the USD numerator and denominator. Count missing conversions separately. They still have a native pair price.
4. Combine markets only after converting to the same base and quote. For example, combine XBT markets in USD using their XBT volumes over the same interval. Do not add BTC volume to XBT volume or double-count a source that already includes these fills.

**Worked candle.** Two matched fills in the same minute sell 2 XBT for 0.004 BTC, then 1 XBT for 0.003 BTC. Open/low = 0.002, close/high = 0.003 BTC per XBT. Volume = 3 XBT, count = 2 and VWAP = 0.007 / 3 ≈ 0.00233333 BTC per XBT. A second signature for the first fill or a third fill awaiting confirmation leaves the matched candle unchanged. When the third fill qualifies, rebuild its original settlement minute.

**Current price fallback.** If there is no eligible fill in the last 24 hours, a site can show `base USD / quote USD` using fresh quotes for both assets. Label the source and timestamp. If either price is stale, show the price as unavailable. Never insert the estimate into candles, volume, last trade or fill count.

## Read directly from Nostr

The [subscription](#quick-start) covers all markets. Select the pair locally after verifying the event. No tracker HTTP request is part of the Nostr protocol. Use the [XBT check](#filter-for-confirmed-xbt-amount-matches) only for pairs starting with `XBT-`.

**Test your collector.** Replay one report from two relays, then add its counterparty’s agreeing report. Count and volume should stay the same. Exercise a spend that confirms and later loses confirmation in a reorg. The matched candle should gain one fill and then lose it. Also check wrong amounts, reused outputs, conflicting terms, missing FX and late arrivals across a bucket boundary.

Also replay the BTC-XMR example as a maker and a taker. Expect a single reported fill at 130 XMR per BTC with no XBT evidence lookup. Reject payloads with both base fields or a reference on a non-XBT pair.

### Optional HTTP example for an existing tracker

Only use this section if you operate a compatible tracker. Set `TRACKER_URL` to your own instance. The `matched` parameter belongs to this HTTP API. Applying `matched=1` to a non-XBT pair would filter out every fill.

```sh
curl -fsS "$TRACKER_URL/api/market?pair=XBT-ETH&step=3600&matched=1"
curl -fsS "$TRACKER_URL/api/market?pair=BTC-XMR&step=3600&matched=0"
```

Use `candles`, `recent`, `volume24` (base units) and `count24` for the selected series. `reported_recent` is unfiltered and can include unmatched or unpriced fills. The optional `XBT-USD` composite currently uses BTC, USDC on Arc and XMR quotes only. It reports missing conversions in `unpriced24`. Native XBT-ETH and XBT-LTC charts do not depend on that composite.
