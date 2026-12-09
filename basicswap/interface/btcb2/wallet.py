"""Coinbase spending policy for the XBT Electrum wallet (Knots 29.5.1)."""

from functools import lru_cache

from basicswap.util import TemporaryError
from basicswap.wallet_backend import ElectrumBackend


def mature_reward(network, height, depth, parent_mtp):
    # GetTxBlocksToMaturity requires maturity + 1 wallet confirmations.
    if network == "mainnet":
        if height < 979919:
            return depth > 6480
        if depth <= 100 or depth > 25920:
            return depth > 25920
        # Expiry applies to newly mined rewards. Older ones keep their term.
        return parent_mtp() >= 1819756800
    if network == "testnet":
        return depth > 3395  # Default testnet4 wallet policy in Knots 29.5.1
    return depth > 100


class XBTElectrumBackend(ElectrumBackend):
    def __init__(self, *args, wallet, **kwargs):
        super().__init__(*args, **kwargs)
        self.wallet = wallet
        # Cache immutable transaction type only. Height and maturity can reorg.
        self.is_coinbase = lru_cache(maxsize=4096)(self._is_coinbase)

    def _is_coinbase(self, txid):
        raw = self.getTransactionRaw(txid)
        if not raw:
            raise TemporaryError("Could not identify an XBT wallet transaction")
        tx = self.wallet.loadTx(bytes.fromhex(raw))
        if self.wallet.getTxid(tx).hex() != txid or not tx.vin:
            raise TemporaryError("Unexpected XBT wallet transaction")
        prev = tx.vin[0].prevout
        return len(tx.vin) == 1 and prev.hash == 0 and prev.n == 0xFFFFFFFF

    def _classified_outputs(self, hashes, min_confirmations=0):
        outputs = super().getBatchUnspent(hashes, min_confirmations)
        for rows in outputs.values():
            for row in rows:
                row["immature"] = self.is_coinbase(row["txid"]) and (
                    row["height"] <= 0 or not self.wallet.rewardIsMature(self, row)
                )
        return outputs

    def getBatchUnspent(self, scripthashes, min_confirmations=0):
        return {
            sh: [row for row in rows if not row["immature"]]
            for sh, rows in self._classified_outputs(
                scripthashes, min_confirmations
            ).items()
        }

    def getUnspentOutputs(self, addresses, min_confirmations=0):
        by_hash = {self._addressToScripthash(addr): addr for addr in addresses}
        batches = self.getBatchUnspent(list(by_hash), min_confirmations)
        return [
            dict(row, address=by_hash[sh])
            for sh, rows in batches.items()
            for row in rows
        ]

    def getDetailedBalance(self, addresses):
        balances = super().getDetailedBalance(addresses)
        # Preserve Electrum's pending debits when a confirmed output is spent.
        funded = {
            self._addressToScripthash(a): a
            for a, b in balances.items()
            if b["confirmed"] > 0
        }
        for sh, rows in self._classified_outputs(list(funded)).items():
            balance = balances[funded[sh]]
            immature = sum(
                row["value"] for row in rows if row["immature"] and row["height"] > 0
            )
            if immature > balance["confirmed"]:
                raise TemporaryError("XBT wallet balance changed during refresh")
            balance["confirmed"] -= immature
            balance["immature"] = immature
        return balances
