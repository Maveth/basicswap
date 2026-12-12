# Light relay and signer extension

This is the taker-side split. The relay checks chains and carries BasicSwap
messages. The extension holds the keys and is the only thing that approves
a signature. The relay has no wallet, no seed, and no AMM.

An AMM posts and signs while nobody is watching, so it cannot run in a
process that has no keys. Market making stays on a full BasicSwap node.

## Relay

```
python -m basicswap.light doc/light-relay.example.json
```

The process prints a pairing code once. It listens on `127.0.0.1:12720`
unless `listen` says otherwise.

The chain backends are this file. Visitors do not choose them. Each coin
is `rpc` or `electrum`.

- `rpc` calls `getrawtransaction` on that coin's node. The user and password
  are the node's login. On the old NAS, XBT RPC is `192.168.0.143:8332`.
  BTC RPC is `127.0.0.1:8432` on that same machine, so a relay running
  somewhere else cannot reach the BTC port until it is bound on the LAN.
- `electrum` takes `ssl://host:port` or `tcp://host:port`. A bare
  `host:port` uses TLS. Public servers and a private Electrum on the LAN
  are the same call. The relay tries them in order.

An empty `nostr_relays` list uses the same five relays the BasicSwap node
uses. Startup connects to one before it serves. The relay publishes an
already-signed kind `4859` event tagged `bsx`. It does not run a relay.

A config that names a wallet, seed, or AMM is refused at startup.

`/v1/ask` is accepted only from the same machine. It queues a prompt the
extension will show. A claim prompt has to include the other side's lock
txid and raw transaction, because approving a claim reveals the secret.

## Extension

Load `extension/` as an unpacked extension. Set the relay URL and the
pairing code in the options page. The extension generates its own keys and
stores them in extension storage. The website cannot read that storage.

The approve window shows the coin, purpose, amount, address, and lock time.
For a claim it also shows the other side's lock. Nothing is approved until
that window is accepted. The approval is an Ed25519 signature over the
exact request the relay queued.

Chain signatures, including the XBT sighash `0x21` lock, are the next piece
inside the extension. This branch does not pretend the relay can sign them.
