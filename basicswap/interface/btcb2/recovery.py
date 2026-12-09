"""Recover a single BTC/XBT deposit to the local wallet on the chain holding it."""

import re
from decimal import Decimal, ROUND_CEILING

from basicswap.chainparams import Coins
from basicswap.contrib.test_framework.messages import (
    COutPoint,
    CTransaction,
    CTxIn,
    CTxOut,
)
from basicswap.interface.btcb2.chainparams import FORK_HEIGHT
from basicswap.util import ensure
from basicswap.util.extkey import ExtKeyPair

BTC_FORK_BLOCK = "00000000000000000001d82da6ecccf08e07afa383f9212b0e1b95cc72430c00"


def wallet_key(swap, ci, address):
    """Use the owning wallet's existing derivation and verify the resulting script."""
    coin = ci.coin_type()
    if ci.useBackend():
        manager = ci.getWalletManager()
        key = manager.getPrivateKey(coin, address) if manager else None
    else:
        info = ci.rpc_wallet("getaddressinfo", [address])
        if (
            not info.get("ismine")
            or info.get("iswatchonly")
            or not info.get("hdkeypath")
        ):
            return None
        root = ExtKeyPair()
        root.set_seed(swap.getWalletKey(coin, 1))
        path = info["hdkeypath"].removeprefix("m/")
        key = root.derive_path(path)._key
    if key and ci.pubkey_to_segwit_address(ci.getPubkey(key)) == address:
        return key
    return None


def check_chains(swap):
    btc, xbt = swap.ci(Coins.BTC), swap.ci(Coins.BTCB2)
    xbt.checkSwapChain()
    if swap.chain == "mainnet":
        ensure(
            btc.getBlockHeaderFromHeight(FORK_HEIGHT)["hash"] == BTC_FORK_BLOCK,
            "BTC wallet is connected to the wrong chain.",
        )
    elif swap.chain == "regtest":
        # XBT regtest activates at height 1; Bitcoin uses 80-byte headers.
        if btc.useBackend():
            raw = btc.getBackend().getServer().call("blockchain.block.header", [1])
        else:
            raw = btc.rpc("getblockheader", [btc.rpc("getblockhash", [1]), False])
        ensure(len(bytes.fromhex(raw)) == 80, "Expected Bitcoin regtest.")
    else:
        raise ValueError("Recovery supports mainnet and regtest.")


def read_output(ci, txid, index):
    if not ci.useBackend():
        out = ci.rpc("gettxout", [txid, index, True])
        ensure(
            out and out["confirmations"] >= 1,
            "Output is spent, missing or unconfirmed.",
        )
        ensure(not out["coinbase"], "Enter an ordinary deposit, not a mining reward.")
        return bytes.fromhex(out["scriptPubKey"]["hex"]), ci.make_int(out["value"])
    backend = ci.getBackend()
    raw = backend.getTransactionRaw(txid)
    ensure(raw, "The deposit transaction was not found on this chain.")
    tx = ci.loadTx(bytes.fromhex(raw))
    ensure(
        ci.getTxid(tx).hex() == txid and index < len(tx.vout),
        "Unknown transaction output.",
    )
    ensure(
        tx.vin and tx.vin[0].prevout.hash != 0,
        "Enter an ordinary deposit, not a mining reward.",
    )
    output = tx.vout[index]
    script = bytes(output.scriptPubKey)
    address = ci.getAddressFromScriptPubKey(script)
    ensure(address, "This output is not a wallet deposit.")
    sh = ci.addressToScripthash(address)
    rows = backend.getBatchUnspent([sh], min_confirmations=1)[sh]
    row = next((r for r in rows if r["txid"] == txid and r["vout"] == index), None)
    ensure(
        row and row["value"] == output.nValue,
        "Output is spent, missing, immature or unconfirmed.",
    )
    ensure(
        ci._verifyTxMerkleElectrum(backend, txid, row["height"]) is True,
        "Waiting for the deposit's verified block header.",
    )
    return script, output.nValue


def check_btc_replay(xbt, address, txid, index):
    # A pending spend can hide an otherwise shared unspent output. Include it.
    message = (
        "Split the matching output in the XBT wallet first and wait for confirmation."
    )
    if not xbt.useBackend():
        ensure(not xbt.rpc("gettxout", [txid, index, False]), message)
        ensure(not xbt.rpc("gettxout", [txid, index, True]), message)
        return
    server = xbt.getBackend().getServer()
    sh = xbt.addressToScripthash(address)
    history = server.call("blockchain.scripthash.get_history", [sh])
    ensure(isinstance(history, list), "XBT address history is unavailable.")
    ensure(
        all(row["height"] > 0 for row in history),
        "Wait for pending XBT activity at this address to confirm.",
    )
    if not any(row["tx_hash"] == txid for row in history):
        return
    # Require a positive confirmed spend of this exact outpoint if the parent is known.
    backend = xbt.getBackend()
    for row in reversed(history):
        spend_id = row["tx_hash"]
        if spend_id == txid:
            continue
        raw = backend.getTransactionRaw(spend_id)
        ensure(raw, "XBT spending history is unavailable.")
        spend = xbt.loadTx(bytes.fromhex(raw))
        if xbt.getTxid(spend).hex() == spend_id and any(
            i.prevout.hash == int(txid, 16) and i.prevout.n == index for i in spend.vin
        ):
            ensure(
                xbt._verifyTxMerkleElectrum(backend, spend_id, row["height"]) is True,
                message,
            )
            return
    raise ValueError(message)


def find_deposits(swap, coin, address):
    ensure(coin in (Coins.BTC, Coins.BTCB2), "Choose the BTC or XBT wallet.")
    swap.checkSystemStatus()
    ci = swap.ci(coin)
    other = Coins.BTCB2 if coin == Coins.BTC else Coins.BTC
    peer = swap.ci(other)
    ensure(ci.useBackend(), "With node RPC, look up a transaction output below.")
    ensure(
        not peer.isWalletLocked() and swap.checkWalletSeed(other),
        "Unlock and verify the other wallet first.",
    )
    address = address.strip() or swap.getCachedAddressForCoin(other)
    ensure(
        wallet_key(swap, peer, address),
        "Use a native SegWit address owned by your other BasicSwap wallet.",
    )
    check_chains(swap)
    sh = ci.addressToScripthash(address)
    rows = ci.getBackend().getBatchUnspent([sh], min_confirmations=1)[sh]
    return [
        {
            "outpoint": f"{row['txid']}:{row['vout']}",
            "amount": ci.format_amount(row["value"]),
        }
        for row in rows
    ]


def recover_deposit(swap, coin, outpoint, *, confirm=None, destination=None):
    """Rebuild and verify the preview before signing. Never add keys to a trading wallet."""
    ensure(coin in (Coins.BTC, Coins.BTCB2), "Choose the BTC or XBT wallet.")
    match = re.fullmatch(r"([0-9a-fA-F]{64}):([0-9]{1,10})", outpoint.strip())
    ensure(match, "Enter the transaction ID followed by a colon and the output number.")
    txid, index = match[1].lower(), int(match[2])
    ensure(index < 0xFFFFFFFF, "Output number out of range.")
    other = Coins.BTCB2 if coin == Coins.BTC else Coins.BTC
    ci, peer = swap.ci(coin), swap.ci(other)
    swap.checkSystemStatus()
    for wallet in (ci, peer):
        ensure(not wallet.isWalletLocked(), "Unlock both wallets to use recovery.")
        ensure(
            swap.checkWalletSeed(wallet.coin_type()),
            "Wallet seed has not been verified.",
        )
    check_chains(swap)
    script, amount = read_output(ci, txid, index)
    ensure(
        len(script) == 22 and script.startswith(bytes((0, 20))),
        "Only native SegWit single-key deposits are supported.",
    )
    address = ci.getAddressFromScriptPubKey(script)
    key = wallet_key(swap, peer, address)
    if key is None:
        # Native XBT coins may need a protected spend before their BTC twin is recovered.
        ensure(
            coin == Coins.BTCB2,
            "This output does not belong to your other BasicSwap wallet.",
        )
        key = wallet_key(swap, ci, address)
        ensure(key, "Neither BasicSwap wallet owns this deposit.")
        ensure(
            read_output(peer, txid, index) == (script, amount),
            "No matching shared BTC output.",
        )
    if coin == Coins.BTC:
        check_btc_replay(peer, address, txid, index)

    wm = swap.getWalletManager()
    for wallet in (ci, peer):
        ensure(
            not wm.isUTXOLocked(wallet.coin_type(), txid, index),
            "This output is reserved for a swap.",
        )
        if not wallet.useBackend():
            locked = wallet.rpc_wallet("listlockunspent")
            ensure(
                not any(u["txid"] == txid and u["vout"] == index for u in locked),
                "Wallet has locked this output.",
            )

    if confirm is None:
        destination = swap.getCachedAddressForCoin(coin)
        if address == destination:
            destination = ci.getNewAddress(True, "split_recovery")
    ensure(destination, "Preview the receiving address first.")
    ensure(
        address != destination and wallet_key(swap, ci, destination),
        "A distinct local receiving address is required.",
    )
    dest_script = ci.getDestForAddress(destination)
    # One native P2WPKH input and one P2WPKH output is at most 110 vbytes.
    fee_rate, _ = swap.getFeeRateForCoin(coin)
    fee = int(
        (Decimal(str(fee_rate)) * ci.COIN() * 110 / 1000).to_integral_value(
            rounding=ROUND_CEILING
        )
    )
    ensure(
        fee > 0 and amount - fee >= 294, "The output is too small for the current fee."
    )
    tx = CTransaction()
    tx.nVersion = 2
    tx.vin = [CTxIn(COutPoint(int(txid, 16), index), nSequence=0xFFFFFFFD)]
    tx.vout = [CTxOut(amount - fee, dest_script)]
    preview = {
        "outpoint": f"{txid}:{index}",
        "amount": ci.format_amount(amount),
        "fee": ci.format_amount(fee),
        "net": ci.format_amount(amount - fee),
        "destination": destination,
        "id": ci.getTxid(tx).hex(),
    }
    if confirm is None:
        return preview
    ensure(confirm == preview["id"], "The fee or destination changed. Preview again.")
    signed = ci._signTxWithKeyLocal(tx.serialize(), key, amount)
    ensure(
        ci.getTxid(signed).hex() == preview["id"],
        "Signed transaction differs from preview.",
    )
    return ci.publishTx(signed)
