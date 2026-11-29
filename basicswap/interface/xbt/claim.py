"""Recover the BTC or XBT payout after the other side of the swap settles."""

import re

from basicswap.basicswap_util import TxStates
from basicswap.db import SwapTx
from basicswap.util import TemporaryError, ensure


def send_claim(
    client, ci, bid, tx_type, cursor, lock_txid, address, kbv, kbs, *args, **kwargs
) -> tuple[bytes, bool]:
    fee_cap = client.coin_clients[ci.coin_type()].get("max_b_lock_claim_fee_sats", 0)
    spend = bid.txns.get(tx_type)
    uncertain = spend is not None and spend.state == TxStates.TX_SENT
    if spend is None:
        raw, fee = ci.createBLockSpendTx(lock_txid, address, kbv, kbs, *args, **kwargs)
        spend = SwapTx(
            bid_id=bid.bid_id,
            tx_type=tx_type,
            txid=ci.getTxid(raw),
            tx_data=raw,
            tx_fee=fee,
        )
        bid.txns[tx_type] = spend
    elif spend.tx_data is None:
        # Older releases recorded this row only after observing confirmation.
        return spend.txid, False
    elif ci.findConfirmedTxnByHash(spend.txid.hex()) is not None:
        return spend.txid, False

    # A crash or a lost RPC reply can leave this exact transaction in flight.
    # Preserve its txid until the node acknowledges it.
    if not uncertain:
        spend.state = TxStates.TX_SENT
        client.add(spend, cursor, upsert=True)
        client.commitDB()
    try:
        sent = ci.publishTx(spend.tx_data)
    except Exception as ex:
        if ci.isTxExistsError(str(ex)):
            return spend.txid, False
        adjusted = adjust_rejected_claim(
            ci,
            spend.tx_data,
            spend.tx_fee,
            kbs,
            ex,
            fee_cap,
            allow_increase=not uncertain,
        )
        if not uncertain:
            spend.state = TxStates.TX_NONE
            if adjusted:
                spend.tx_data, spend.tx_fee = adjusted
                spend.txid = ci.getTxid(spend.tx_data)
            client.add(spend, cursor, upsert=True)
            client.commitDB()
        raise TemporaryError(
            f"Chain B claim pending at {spend.tx_fee} sats fee: {ex}"
        ) from ex

    if sent is None:
        raise TemporaryError("No answer publishing the chain B claim.")
    ensure(sent == spend.txid.hex(), "Unexpected chain B claim txid")
    return spend.txid, True


def adjust_rejected_claim(
    ci, tx_bytes, paid, key, error, fee_cap, *, allow_increase=True
):
    # Core reports absolute fees in sats in its policy rejection. Some
    # Electrum backends relay just the reason and omit the amounts.
    message = str(error).lower()
    floor = re.search(r"\b(?:min relay fee|mempool min fee) not met\b", message)
    if floor is None:
        raise error
    amounts = re.match(r",\s*(\d{1,16})\s*<\s*(\d{1,16})\b", message[floor.end() :])
    if allow_increase and amounts and int(amounts[1]) == paid:
        required = int(amounts[2])
        if paid < required <= fee_cap:
            tx = ci.loadTx(tx_bytes)
            ensure(len(tx.vin) == len(tx.vout) == 1, "Unexpected chain B claim")
            value_in = tx.vout[0].nValue + paid
            if value_in - required >= ci.getdustlimit():
                tx.vout[0].nValue = value_in - required
                signed = ci.signTxWithKey(
                    tx.serialize_without_witness(), key, prev_amount=value_in
                )
                return signed, required
    return None
