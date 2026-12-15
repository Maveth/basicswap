# Reporting completed swaps over Nostr

Open **Settings → General**, choose your reporting preferences and click **Save reporting preference**. Changes apply to future settlements. New mainnet installations enable maker and taker reports, per-swap reporting keys, and XBT transaction references for amount matching. Upgrades preserve existing preferences, including disabled reporting.

| Option | What becomes public |
| --- | --- |
| Publish completed swaps from my offers (maker) | One signed report per eligible completed fill on your offers. Turn this off to stop publishing. |
| Include all trading pairs in future reports | Covers all public trading pairs from the time you enable it. New mainnet installations enable it. Existing installations retain the original three markets until you opt in. |
| Also publish swaps from offers I take (taker) | Includes your side of future fills on compatible offers. Readers count a shared fill ID once. |
| Use a separate Nostr key for each completed swap | Signs each participant's report with a key specific to that swap. Retries reuse that key. On upgrades the legacy key policy stays in effect until you enable rotation again. |
| Include XBT transaction IDs for amount matching | Adds the available lock outpoint and spending transaction. Readers can look up the XBT addresses regardless of signing key. |

Reports contain the pair, maker direction, both amounts, settlement time and fill ID. With all-pair reporting off, only XBT/BTC, XBT/USDC (Arc) and XBT/XMR are eligible. XBT references only apply to XBT pairs. Timing, amounts, counterparties and relay connections may still link reports. Relays and readers may retain published copies.

The publisher uses the first active Nostr transport and its relays. Self-bids, pending swaps, failures and refunds are excluded. It checks for completions about every five seconds and can catch up on up to seven days after downtime.

For BasicSwap's built-in XBT chart, set `market_authors` to the public keys you want to follow in the Nostr network settings and restart. This chart reads XBT/BTC, XBT/USDC (Arc) and XBT/XMR. A list containing a participant's usual key cannot discover their separate per-swap keys.

Independent collectors can subscribe by completion topic and verify reports from any key. The [site integration guide](nostr-market-site-guide.md) lists all 14 markets in the six-asset integration, explains per-pair evidence rules and includes working price calculations for both report formats.
