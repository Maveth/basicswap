# Bitcoin Blake2b (XBT)

Use `basicswap-prepare --addcoin=bitcoinblake2b` to add XBT to an existing installation. On a new installation, include `bitcoinblake2b` in `--withcoins`. Select `bitcoin` for SHA-256 BTC and `monero` for XMR. Run BasicSwap and let the selected nodes synchronize before funding a wallet.

## Connecting to the XBT chain

Knots RPC is the default. Use a managed XBT Knots node or configure your existing XBT node in the Bitcoin Blake2b chain client settings. XBT and BTC use separate wallet keys and data directories.

For a light wallet, add XBT with `basicswap-prepare --addcoin=bitcoinblake2b --xbt-mode=electrum`. On a fresh installation, use `--withcoins=bitcoinblake2b,monero` or `--withcoins=bitcoinblake2b,bitcoin` and the same mode option. Particl messaging and the other side of the swap retain their normal setup requirements.

Electrum mode signs locally and verifies the header chain, fork checkpoint and transaction inclusion. On a fresh connection BasicSwap tries Lazarus (`electrum.lazarus-xbt.xyz:50002`) first, then Paperclip (`pool.paperclip-xbt.xyz:50002`). Kilombino (`fulcrum.kilombino.com:17717`) and XorPool (`electrum.bitcoinxor.org:50002`) are additional fallbacks. All four use TLS. A public server can associate the scripts you query with your connection. To use your own XBT indexer, supply `--xbt-electrum-server=your-host:50002:ssl` with Electrum mode. The explicit server list replaces the public defaults. Testnet4 uses Knots RPC.

## Funding and swaps

XBT addresses look like Bitcoin addresses. Select the intended network in the sending wallet and use coins already separated onto that chain when funding from a wallet with pre-fork history. BasicSwap checks the XBT fork checkpoint on mainnet and uses unified signatures for XBT swap spends.

BasicSwap uses the last trade on NonKYC’s BTCB2/USDT market and the reported USDT/USD conversion for the XBT reference price. It combines this with the BTC or XMR USD price to suggest a pair rate. Inactive markets and trades older than 15 minutes are ignored at fetch time. You can enter your own rate when making an offer or disable NonKYC in the rate source settings. Both BTC/XBT and XMR/XBT settle on chain. Keep BasicSwap running through settlement or refund so the wallets can act within the time locks.

### If the BTC claim is waiting for fees

A BTC node can raise its minimum relay fee between accepting an offer and receiving the claim. BasicSwap saves the signed claim before broadcasting and retries it at the agreed fee. The bid events show the rejection and the fee the node requested when available. Keep the client running so it can finish settlement when the node accepts the claim. Each participant reports its own progress. The XBT recipient can show Completed while the BTC recipient is still waiting to claim.

To authorize a higher fee, set `max_b_lock_claim_fee_sats` in the receiving chain's entry in `basicswap.json` and restart BasicSwap. For example, `"max_b_lock_claim_fee_sats": 550` under `chainclients.bitcoin` permits a total fee of up to 550 BTC sats on a chain B claim or refund that would otherwise be rejected. This limit applies per BTC/XBT claim or refund on the configured chain. The default is zero, which disables automatic increases. After a lost broadcast reply the client keeps the same signed transaction and txid, including across restarts. The client only raises the fee when the node reports both the paid and required amounts and the remaining payout clears the wallet's dust threshold. A bid already marked Error by an older client needs individual review before recovery.
