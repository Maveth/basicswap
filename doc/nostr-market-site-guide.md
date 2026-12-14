# Build an XBT price chart from completed BasicSwap swaps

For a public price chart, use **one row per completed fill with a confirmed XBT amount match** for the price, candles and volume. Keep a separate trade list for all valid participant reports. That lets readers see pending or uncorroborated activity without giving it weight in the headline price.

A collector needs public Nostr relay access, persistent storage and read access to the **Bitcoin Blake2b (XBT) mainnet** chain. No wallet or signing key is required.

## Quick start

1. **Subscribe.** Open a WebSocket to a relay used by participating BasicSwap nodes. Examples include `wss://relay.primal.net`, `wss://nos.lol` and `wss://nostr.mom`. Send this Nostr subscription on each connection. For a rolling backfill, add `since` set to the current Unix second minus 604800.

   ```json
   ["REQ","xbt-fills",{"kinds":[30078],"#t":["basicswap-swap-complete-v2","basicswap-swap-complete-v3"]}]
   ```

2. **Read and validate.** Process stored and live `EVENT` messages. Keep listening after `EOSE` (end of stored events). Omitting `authors` discovers reports from any key. Each v3 fill can use a separate reporting key. An author allowlist can omit those fills. Use the shared fill ID and amount checks for a chart that accepts all reporting keys. Verify every event as described below.
3. **Reconcile reports and check references.** Either participant can report a trade. Store the signed reports, select one canonical fill and verify its XBT evidence. **Amount matching happens at the consumer.** Nostr has no relay filter for a confirmed amount match.
4. **Build charts from eligible fills.** Apply the match filter before computing the last price, candles, VWAP, volume or fill count. A later confirmation, replacement report or chain reorganization can change an existing candle.

Persist history across restarts. On reconnect, overlap the previous seven days to catch late deliveries. Page busy backfills by time and, if necessary, by author. Overlap the boundary second. Flag incomplete coverage when a relay caps even a one-second query or is unreachable.

## Decode a report

### Other trading pairs

Use the same v3 subscription and proof checks for all new markets. For a pair such as `BTC-XMR`, use `base_units` instead of `xbt_units`. The maker buys or sells the first asset in the pair. A non-XBT report cannot have an XBT reference or an XBT amount match. Keep it out of XBT-only volume and verification statistics.

The first asset in this order becomes the base, regardless of who reports the trade.

`XBT BTC USDC_ARC XMR ETH LTC BCH DCR DOGE DASH FIRO NMC PIVX WOW USDT0_STABLE`

Use BasicSwap units for both sides. XMR has 12 decimals and WOW has 11. The others have 8, including ETH and USDC_ARC. For example, 100000000 BTC units and 130000000000000 XMR units give 130 XMR per BTC. Divide each amount by its own scale before dividing quote by base.

For a current price, use the latest eligible fill in the previous 24 hours. If none qualifies, label an oracle cross-rate and show its timestamp. Divide base USD by quote USD using fresh prices for both assets. Never add an oracle observation to the fill count, volume or candles. If either price is stale, leave the estimate unavailable.

### XBT reports

Example decoded `content` for a v3 fill (illustrative values). The signed envelope carries this object as a JSON **string**.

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
| `pair` | `XBT-BTC`, `XBT-USDC_ARC`, `XBT-XMR`, `XBT-ETH` or `XBT-LTC`. XBT comes first whenever present. |
| `xbt_units`, `quote_units` | Positive integers below 2⁶³. Divide XBT, BTC and BasicSwap USDC (Arc) amounts by 10⁸. Divide XMR by 10¹². Use lossless integer parsing and decimal or rational arithmetic. |
| `maker_side` | `sell` if the maker supplied XBT, `buy` if the maker received it. Older v2 records can omit this field. |
| `reporter_role` | v3 requires `maker` or `taker`. v2 is maker-only and omits this field. |
| `xbt_reference` | Optional object with lock transaction ID `txid`, zero-based output index `vout` and spending transaction ID `spend`. Each transaction ID is 64 lowercase hex characters. |

The example records **2 XBT for 0.004 BTC**, or **0.002 BTC per XBT**. Its signature would attest to the participant's report. Without a reference from either agreeing participant, the fill is eligible only for the reported series. To share references for future trades, a participant enables **Include XBT transaction IDs in future reports** in the reporting settings. This publicly links their Nostr identity to transactions whose addresses can be looked up. [Reporting settings](nostr-market.md)

## Verify signatures and count each fill once

- Verify the canonical Nostr event ID and Schnorr signature. Require kind `30078`, the expected mainnet coordinate and valid field types. The BasicSwap reader accepts settlements within the trailing seven days and rejects future timestamps.
- **v2:** Require exactly `[["d","basicswap-swap-complete-v2:mainnet:<fill_id>"],["t","basicswap-swap-complete-v2"]]`. The chart key is **(author, fill_id)**.
- **v3:** Use the same two tags with `v3` in both strings, followed by `["proof","<128 hex digits>"]`. Verify this BIP340 signature with the x-only public key in `fill_id`. Its message is the NIP-01 event digest computed with **only the first two tags**, the original author, timestamp, kind and exact signed content string. Verify the outer event signature with **all three tags**. The proof establishes knowledge of a key derived from the offer and bid identifiers. The chart key is **fill_id across authors and relays**. [Publisher implementation](../basicswap/network/nostr/market.py)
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

**What the check establishes:** an XBT output of the reported size was spent near settlement. A refund, unrelated payment or self-trade can still satisfy it. The quote amount remains participant-reported. Label the series **XBT amount matched**; a match alone cannot establish the execution price or prove both swap legs settled.

## Make candles and a USD composite

1. Select canonical fills for the pair and evidence policy. For each fill, calculate `price = (quote_units / quote_scale) / (xbt_units / 100000000)`. Order by `(settled_at, author, fill_id)`. The final fill gives the last settled price.
2. Bucket UTC seconds with `start = settled_at // interval * interval`. For each bucket, take first, maximum, minimum and last fill price for OHLC. Sum both amounts for volumes. **VWAP = total quote coins / total XBT**. Count unique fills. Empty intervals have zero observed volume and no observed price.
3. For a **USD price series**, first convert each eligible fill's quote amount to USD at a timestamped BTC/USD, USDC/USD or XMR/USD rate available at or before settlement. Compute OHLC from those converted fill prices. Divide total USD turnover by total eligible XBT for VWAP. Omit fills missing a suitable FX rate from USD stats and track their count. They still have a native pair price.
4. Combine venues using each venue's XBT volume over the **same interval**. For example, 2 matched XBT at a $120 VWAP and 8 exchange XBT at a $100 VWAP give a $104 composite VWAP. An exchange close used in place of exchange VWAP gives an approximation. Avoid counting BasicSwap twice if an input price already includes its volume.

**Worked candle.** Two matched fills in the same minute sell 2 XBT for 0.004 BTC, then 1 XBT for 0.003 BTC. Open/low = 0.002, close/high = 0.003 BTC per XBT. Volume = 3 XBT, count = 2 and VWAP = 0.007 / 3 ≈ 0.00233333 BTC per XBT. A second signature for the first fill or a third fill awaiting confirmation leaves the matched candle unchanged. When the third fill qualifies, rebuild its original settlement minute.

## Read directly from Nostr

Run the collector on your own infrastructure. Subscribe to public Nostr relays for signed fill reports and use an XBT mainnet node or explorer to verify the referenced amounts. These two sources are sufficient to build native pair charts. For USD charts, also supply historical conversion rates.

1. **Collect the reports.** Send the [WebSocket subscription](#quick-start) to the public relays. It returns both completion topics, including reports from previously unseen keys. [Verify the signatures and deduplicate](#verify-signatures-and-count-each-fill-once) so a maker and taker reporting the same v3 fill count once.
2. **Check the XBT amount locally.** When a report contains `xbt_reference`, fetch the spending transaction from your XBT source. For example, substitute the value of `xbt_reference.spend` in `https://mempool.guide/api/tx/<spend>`. Apply the [amount-match check](#filter-for-confirmed-xbt-amount-matches) to confirm that it spent the referenced lock output, that the output contained exactly `xbt_units` satoshis, and that the spend confirmed within the settlement window.
3. **Filter before charting.** Include a fill once its evidence is fresh and the outpoint is unique to that fill. Keep pending or reference-free reports in the trade list. When a pending spend confirms, update the candle for the original settlement time. Use these same eligible fills for [USD conversion, volume and VWAP](#make-candles-and-a-usd-composite).

**Test your collector.** Replay one report from two relays, then add its counterparty’s agreeing report. Count and volume should stay the same. Exercise a spend that confirms and later loses confirmation in a reorg. The matched candle should gain one fill and then lose it. Also check wrong amounts, reused outputs, conflicting terms, missing FX and late arrivals across a bucket boundary.

### Optional HTTP example for an existing tracker

If you already run a tracker that serves the Paperclip market API, set `TRACKER_URL` to **your own instance’s HTTP base URL**. This request reads hourly USD candles that your tracker has already filtered. The `matched=1` parameter applies only to this HTTP API. For a direct Nostr integration, use the three steps above.

```sh
curl -fsS "$TRACKER_URL/api/market?pair=XBT-USD&step=3600&matched=1"
```

Use `candles`, `recent`, `volume24` (XBT satoshis) and `count24` for the filtered chart. `reported_recent` is the **unfiltered** trade list and can include unmatched or unpriced fills. Use `pair=XBT-BTC`, `XBT-USDC_ARC` or `XBT-XMR` for native prices. The USD response also includes `unpriced24` for eligible fills missing FX coverage.
