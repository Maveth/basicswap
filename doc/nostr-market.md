# XBT swap reports over Nostr (draft v1)

BasicSwap can publish completed mainnet maker fills for XBT/BTC and XBT/USDC on Arc. Publishing and chart subscriptions are opt-in. In basicswap.json set the top-level `market_publish_from` to the Unix timestamp from which you consent to reporting. The first eligible interval starts at the next whole UTC hour (or that timestamp if already aligned). Remove the setting to stop future publications. Public events may be retained indefinitely. A single-fill hour reveals its amounts and approximate timing. The signing key links reports to the maker's public Nostr identity.

The first active Nostr transport publishes using its configured signing key and relays. Keep that identity stable. The publisher scans the previous seven days of completed bids, catching up after a restart. Only fills against this node's own offers qualify. Self-bids, failed and refunded swaps, and the current incomplete hour are excluded. An hour without executions generates no event. Missing data can also mean the publisher or relay was offline.

For website deployments, follow the [site integration guide](nostr-market-site-guide.md).

## Consuming reports

Connect to a maker's configured relays using a standard Nostr client. Replace PUBKEY with the maker's 64-character lowercase hex Nostr public key. Send this subscription to each relay:

```json
["REQ","xbt-swaps",{"kinds":[30078],"#t":["basicswap-market-v1"],"authors":["PUBKEY"]}]
```

After verifying the Nostr ID and Schnorr signature, read the JSON-encoded content. For example:

```json
{"hour":1800000000,"quote":"BTC","xbt_units":500000000,"quote_units":1300000,"fills":2}
```

Here `hour` is the Unix start of a UTC hour. Both amounts are integer **BasicSwap units of 10^-8**, including USDC_ARC. The example represents 5 XBT exchanged for 0.013 BTC. The event uses NIP-78 kind 30078, creation time `hour + 3600`, a `d` tag of `basicswap-market-v1:mainnet:XBT-BTC:1800000000`, and a `t` tag of `basicswap-market-v1`. The second quote symbol is `USDC_ARC`. The two tags are emitted in d, t order. There are no wallet addresses, transaction IDs, bid IDs or counterparty keys in the report.

Deduplicate by (kind, author, d) across relays and restarts. For equal creation times retain the lexicographically lowest event ID. Allowlist makers you trust. Multiple keys can belong to one operator, and a valid signature attests to the publisher's claim only. For each pair, divide the sum of quote units by the sum of XBT units to obtain the volume-weighted price. A consumer such as xbt.live can select its own dollar conversion, coverage policy and weighting. Inspect the DEX-only series independently if xbt.live also incorporates the same trades into its published reference.

## Displaying reports on the BasicSwap chart

In each desired Nostr network entry, set `market_authors` to a list of trusted maker public keys, up to 16. Restart after editing settings. Include your own public key to display your own reports. Reading requires no publication. The seven-day subscription backfills retained events when the client reconnects.

The XBT chart converts BTC or USDC to USD with historical CoinGecko observations at or before the hourly close, at most 24 hours old. For each completed UTC hour with eligible swaps, the chart uses the NonKYC XBT/USDT hourly close and XBT base volume. This is the market used for the XBT.live headline. USDT is treated as a dollar proxy, consistent with the reference. The exchange input is a closing price, while the BasicSwap input is the execution VWAP. Each price receives its venue's share of combined XBT volume for that hour. With 2 XBT swapped at $120 and 8 XBT traded on NonKYC with a $100 close, the chart displays $104. A reported zero NonKYC volume gives swaps full weight. Missing candles leave the XBT.live reference alone. Other XBT.live observations remain visible as received. The reference is never counted as a third venue. Hover over an orange point to see the swap average, both volumes and the swap weight. These prices are used only for chart display.
