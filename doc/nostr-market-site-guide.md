# Adding BasicSwap executions to an XBT price chart

**Status:** Integration guide for the proposed v1 feed in [Paperclip BasicSwap PR #5](https://github.com/connorslab/basicswap/pull/5). Start with a staging chart. Production data requires at least one participating maker running a compatible build with reporting enabled.

## 1. Get the connection details

Ask each participating maker for their **64-character lowercase hex Nostr public key**, **readable WebSocket relay URLs**, and **the UTC date they enabled reporting**. Confirm the key with the operator through a known channel. Keep a list of approved keys with effective dates so a key rotation cannot count the same maker twice.

A website can run a read-only collector on its backend using an ordinary Nostr client. It needs working relay connections and persistent storage. It does not need a BasicSwap installation, a funded wallet, a maker's private key, or access to anyone's swap database.

## 2. Subscribe and recover missed events

Open a WebSocket to each supplied relay. Send a NIP-01 request of this form, replacing the author and the example timestamp. Set `since` to the current Unix time minus seven days on startup and reconnect. This overlap handles delayed publication after a maker restarts.

```json
["REQ","xbt-market",{"kinds":[30078],"#t":["basicswap-market-v1"],"authors":["<maker-hex-pubkey>"],"since":1799395200}]
```

Process each `["EVENT","xbt-market",event]` from both the initial replay and the live subscription. `EOSE` ends the stored replay on that relay; keep the connection open. Reconnect with backoff on disconnect and record relay errors or rejected subscriptions. Persist accepted reports locally for long-term charts. Makers rebuild up to seven days of history, and relay retention varies.

## 3. Verify and store one row per maker, pair and hour

Use the Nostr library's event verification routine on the original event. Check both its canonical ID and BIP-340 signature before ingesting the content. A genuine signature identifies the reporting key. It is a maker's attestation of execution, not an independent audit of its trading volume.

For this version require:

- An approved author, kind `30078`, and topic `basicswap-market-v1`.
- JSON content containing `hour`, `quote`, `xbt_units`, `quote_units`, and `fills`. The quote is `BTC` or `USDC_ARC`. The three totals are positive integers below 2^63. Use a lossless JSON integer parser if your language uses floating-point numbers by default.
- `hour` is a Unix timestamp in **seconds**, divisible by 3600, for a completed UTC hour. The event's `created_at` equals `hour + 3600`. The tags are `[["d","basicswap-market-v1:mainnet:XBT-<quote>:<hour>"],["t","basicswap-market-v1"]]`. Enforce the seven-day window for normal live ingestion. A separate historical import should still verify signatures and key validity at the event time.

Example decoded content:

```json
{"hour":1800000000,"quote":"BTC","xbt_units":500000000,"quote_units":1300000,"fills":2}
```

Both sides use **100,000,000 BasicSwap units per coin or token**, including USDC on Arc. This example represents two fills totaling 5 XBT and 0.013 BTC, or **0.0026 BTC per XBT**. Makers report both swap directions in the same orientation and report only their own completed maker fills.

For SQLite, store the validated event as follows. The named parameters come from the verified event. The key includes the protocol version and network through the signed coordinate.

```sql
CREATE TABLE IF NOT EXISTS market_reports (
    author TEXT NOT NULL, coordinate TEXT NOT NULL,
    event_id TEXT NOT NULL, hour INTEGER NOT NULL, quote TEXT NOT NULL,
    xbt_units INTEGER NOT NULL, quote_units INTEGER NOT NULL, fills INTEGER NOT NULL,
    PRIMARY KEY (author, coordinate)
);

INSERT INTO market_reports VALUES
    (:author, :coordinate, :event_id, :hour, :quote, :xbt_units, :quote_units, :fills)
ON CONFLICT(author, coordinate) DO UPDATE SET
    event_id = excluded.event_id, xbt_units = excluded.xbt_units,
    quote_units = excluded.quote_units, fills = excluded.fills
WHERE excluded.event_id < market_reports.event_id;
```

All valid reports for the same coordinate have the same creation time. The lower event ID wins that tie under the Nostr addressable-event rule. Recompute a changed hour from stored rows. Adding every incoming message to a running volume counter will double-count relay copies and replays.

## 4. Build an hourly price

First sum the base and quote amounts across accepted makers **within each pair**. Divide total quote by total XBT for its execution VWAP. For a USD chart, convert each pair's total quote amount using a timestamped BTC/USD or USDC/USD observation at or before the end of that hour. The draft accepts observations up to 24 hours old. Exclude a pair with missing or stale FX and expose its coverage separately. Then divide the combined eligible dollar value by the combined eligible XBT volume.

For the NonKYC input, request [hourly XBT/USDT candles](https://api.nonkyc.io/api/v2/market/candles?symbol=XBT%2FUSDT&resolution=60&countBack=170&firstDataRequest=1). A bar's `time` is the **start in milliseconds**. Join it to the Nostr hour using `bar.time == report.hour * 1000`. Skip the still-open candle. Use its `volume` in XBT and its `close` in USDT per XBT. The draft treats USDT as a dollar proxy, following the XBT.live headline convention. Disclose that convention if using it.

```text
BasicSwap weight = BasicSwap XBT volume / (BasicSwap XBT volume + NonKYC XBT volume)
Hourly price     = BasicSwap execution VWAP × BasicSwap weight
                 + NonKYC candle close × (1 − BasicSwap weight)
```

For **2 XBT at $120** on BasicSwap and **8 XBT with a $100 close** on NonKYC, the weights are **20% / 80%** and the chart point is **$104**. This is a volume-weighted blend of the two source prices. The NonKYC candle close is not an exchange execution VWAP.

- **No eligible swap reports:** keep the ordinary market reference. Display swap coverage as “no reports” where coverage is unknown.
- **Known zero NonKYC volume:** a valid zero-volume candle and eligible swaps give BasicSwap 100% weight.
- **Missing or malformed NonKYC candle:** keep the existing reference and omit the blend. Missing volume does not imply zero trades.
- **Additional exchanges in future:** add each independent venue's same-hour XBT volume and price once. XBT.live's NonKYC-derived headline and the direct NonKYC candle represent one source. Likewise, feeding an already blended headline back into this calculation counts the swaps twice.

## 5. Enable it on a site

Run the collector under the site's normal service supervisor, persist the database across restarts, and serve cached chart points from the site's backend. On the chart, show the UTC interval, swap fill count, reported XBT volume, exchange XBT volume, swap execution VWAP, and resulting weight. Label coverage **reported BasicSwap volume**. A quiet hour cannot establish whether every maker was online.

Before including the series in a public headline, check it in a shadow chart:

1. Send a known signed fixture through two test relays. Confirm one stored row. Replay it after restarting the collector and check that volume stays the same.
2. Confirm a bad signature, unknown author, open hour, and mismatched coordinate produce no row.
3. Verify the $104 example, an equal-volume 50/50 hour, an explicit zero exchange-volume hour, and a missing candle. Ensure future FX observations cannot change historical points.
4. Confirm a relay outage leaves the existing reference available. Track each relay's connection state, latest accepted report per maker, and last successful exchange fetch separately. No new swap activity by itself is not an outage.

**Handoff from the maker:** validated public key, relay URLs, reporting start time, supported pairs, and one signed example event when available. These deployment-specific values must come from the participating operator.

Protocol references: [NIP-01 events and subscriptions](https://github.com/nostr-protocol/nips/blob/master/01.md), [NIP-78 application data](https://github.com/nostr-protocol/nips/blob/master/78.md), and the [draft publisher specification](nostr-market.md).
