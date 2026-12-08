# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

import importlib.util
import os
import unittest
from types import SimpleNamespace
from unittest.mock import patch

_SCRIPT_PATH = os.path.join(
    os.path.dirname(__file__), "..", "..", "scripts", "createoffers.py"
)
_spec = importlib.util.spec_from_file_location("createoffers", _SCRIPT_PATH)
createoffers = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(createoffers)

reconcile_state_keys = createoffers.reconcile_state_keys


class ReconcileStateKeysTest(unittest.TestCase):
    def test_migrates_legacy_name_keys_to_id(self):
        config = {"offers": [{"id": "offer_1", "name": "Foo"}]}
        state = {
            "offers": {"Foo": [{"offer_id": "aa"}]},
            "template_tracking": {"Foo": {"sold_by_offer": {"aa": 5}}},
        }
        changed = reconcile_state_keys(config, state)
        self.assertTrue(changed)
        self.assertEqual(state["offers"], {"offer_1": [{"offer_id": "aa"}]})
        self.assertEqual(
            state["template_tracking"], {"offer_1": {"sold_by_offer": {"aa": 5}}}
        )

    def test_keeps_valid_id_keys_untouched(self):
        config = {"offers": [{"id": "offer_1", "name": "Foo"}]}
        state = {"offers": {"offer_1": [{"offer_id": "aa"}]}}
        changed = reconcile_state_keys(config, state)
        self.assertFalse(changed)
        self.assertEqual(state["offers"], {"offer_1": [{"offer_id": "aa"}]})

    def test_drops_state_for_reset_or_deleted_template(self):
        # A regenerated id (reset) or removed template leaves state matching neither
        # a current id nor a current name -> dropped.
        config = {"offers": [{"id": "offer_new", "name": "Foo"}]}
        state = {"template_tracking": {"offer_old": {"sold_by_offer": {"aa": 5}}}}
        changed = reconcile_state_keys(config, state)
        self.assertTrue(changed)
        self.assertEqual(state["template_tracking"], {})

    def test_migration_does_not_clobber_existing_id_entry(self):
        config = {"offers": [{"id": "offer_1", "name": "Foo"}]}
        state = {
            "offers": {
                "offer_1": [{"offer_id": "new"}],
                "Foo": [{"offer_id": "stale"}],
            }
        }
        reconcile_state_keys(config, state)
        self.assertEqual(state["offers"], {"offer_1": [{"offer_id": "new"}]})

    def test_reconciles_bids(self):
        config = {"bids": [{"id": "bid_1", "name": "B"}]}
        state = {"bids": {"B": [{"bid_id": "aa", "active": True}]}}
        changed = reconcile_state_keys(config, state)
        self.assertTrue(changed)
        self.assertEqual(state["bids"], {"bid_1": [{"bid_id": "aa", "active": True}]})


class OfferBookRateTest(unittest.TestCase):
    def test_offer_uses_book_price_with_adjustment(self):
        coins = {
            name: dict(id=coin_id, name=name, ticker=name, min_amount="0.001",
                       max_amount="1000000", decimal_places=8)
            for name, coin_id in (("USDC", 21), ("XBT", 23))
        }
        template = dict(id="maker", name="maker", coin_from="USDC", coin_to="XBT",
                        amount=1, minrate=0.001, ratetweakpercent=2,
                        min_coin_from_amt=0, address="auto", amount_variable=True)
        config = dict(offers=[template], fee_reserve_mult=1, min_seconds_between_offers=1,
                      max_seconds_between_offers=1)

        def api(endpoint, data):
            if endpoint in ("sentoffers", "sentbids"):
                return []
            if endpoint == "offers":
                return [dict(offer_id="other", auto_accept_type=1, rate="0.008")]
            if endpoint == "rates":
                return {"oracle": {"rate_inferred": "0.006"}}
            self.fail(f"Unexpected API request: {endpoint}")

        for mode in ("all", "true", "only", "minrate"):
            with (
                self.subTest(mode=mode),
                patch.dict(createoffers.coins_map, coins),
                patch.object(createoffers, "read_json_api", api),
                patch.object(createoffers, "get_wallet_info", return_value={"balance": 3}),
                patch.object(createoffers, "get_fee_reserve", return_value=0.01),
                patch.object(createoffers, "submit", return_value="new") as submit,
                patch.object(createoffers, "finish_submission"),
            ):
                template["adjust_rates_based_on_market"] = mode
                createoffers.process_offers(SimpleNamespace(debug=False), config, {})
                submit.assert_called_once()
                self.assertAlmostEqual(submit.call_args.args[-1]["rate"], 0.00816)

    def test_usdc_xbt_match_after_initial_page(self):
        rows = [dict(offer_id=str(i), auto_accept_type=0, rate="0.001") for i in range(25)]
        rows.append(dict(offer_id="later", auto_accept_type=1, rate="0.007"))

        def api(endpoint, filters):
            self.assertEqual(endpoint, "offers")
            self.assertEqual((filters["coin_from"], filters["coin_to"]), (21, 23))
            self.assertFalse(filters["include_sent"])
            start = filters["offset"]
            return rows[start:start + filters["limit"]]

        self.assertEqual(createoffers.safety.offer_book_rate(api, 21, 23, "accept_all"), 0.007)
        rows.pop()
        self.assertIsNone(createoffers.safety.offer_book_rate(api, 21, 23, "accept_all"))


class PrebidDoesNotHideOfferTest(unittest.TestCase):
    def _coins(self):
        return {
            name: dict(id=coin_id, name=name, ticker=name, min_amount="0.001",
                       max_amount="1000000", decimal_places=8)
            for name, coin_id in (("USDC", 21), ("XBT", 23))
        }

    def _template(self, **extra):
        template = dict(
            id="maker", name="maker", coin_from="USDC", coin_to="XBT",
            amount=5, minrate=0.001, ratetweakpercent=2, min_coin_from_amt=0,
            address="auto", amount_variable=True, amount_step=1,
            adjust_rates_based_on_market="false", offer_valid_seconds=900,
            swap_type="adaptor_sig", lock_hours=4,
        )
        template.update(extra)
        return template

    def _run(self, api, template, state, balance="20"):
        config = dict(
            offers=[template], fee_reserve_mult=1,
            min_seconds_between_offers=1, max_seconds_between_offers=1,
        )
        with (
            patch.dict(createoffers.coins_map, self._coins()),
            patch.object(createoffers, "read_json_api", api),
            patch.object(createoffers, "get_wallet_info", return_value={"balance": balance}),
            patch.object(createoffers, "get_fee_reserve", return_value=0.01),
            patch.object(createoffers, "submit", side_effect=lambda *args: args[3] + "-id") as submit,
            patch.object(createoffers, "finish_submission"),
        ):
            createoffers.process_offers(SimpleNamespace(debug=False), config, state)
        return submit

    def _api(self, book, bids=None):
        def api(endpoint, data=None):
            if endpoint in ("sentoffers", "sentbids"):
                return []
            if endpoint == "offers":
                return list(book) if (data or {}).get("offset", 0) == 0 else []
            if endpoint == "rates":
                return {"oracle": {"rate_inferred": "0.008"}}
            if endpoint == "validateamount":
                return data["amount"]
            if endpoint.startswith("identities/"):
                return {}
            if endpoint.startswith("bids/"):
                return (bids or {}).get(endpoint.split("/", 1)[1], {})
            self.fail(f"Unexpected API request: {endpoint}")
        return api

    def test_open_prebid_still_posts_when_balance_remains(self):
        state = {"prebids": {"maker": [{"bid_id": "open"}]}}
        bids = {"open": {"bid_state_ind": 9, "amt_to": "2.5", "expired_at": 0}}
        submit = self._run(self._api([], bids), self._template(), state)
        endpoints = [call.args[3] for call in submit.call_args_list]
        self.assertEqual(endpoints, ["offers/new"])
        self.assertEqual(submit.call_args.args[-1]["amt_from"], 5)

    def test_in_range_offers_are_all_taken_then_the_offer_is_posted(self):
        book = [
            dict(offer_id="cheap-a", addr_from="peer", rate="100", amount_from="0.01",
                 amount_negotiable=True, min_bid_amount="0.001", auto_accept_type=1),
            dict(offer_id="cheap-b", addr_from="peer", rate="110", amount_from="0.01",
                 amount_negotiable=True, min_bid_amount="0.001", auto_accept_type=1),
            dict(offer_id="dear", addr_from="peer", rate="1000", amount_from="0.01",
                 amount_negotiable=True, min_bid_amount="0.001", auto_accept_type=1),
        ]
        template = self._template(attempt_bids_first=True, max_bid_percentage=100,
                                  bid_strategy="balanced")
        submit = self._run(self._api(book), template, {})
        endpoints = [call.args[3] for call in submit.call_args_list]
        self.assertEqual(endpoints, ["bids/new", "bids/new", "offers/new"])
        taken = [call.args[-1]["offer_id"] for call in submit.call_args_list if call.args[3] == "bids/new"]
        self.assertEqual(taken, ["cheap-a", "cheap-b"])
        self.assertEqual(submit.call_args_list[-1].args[-1]["amt_from"], 5)

    def test_failed_prebid_still_waits_for_reconciliation(self):
        state = {"prebids": {"maker": [{"bid_id": "bad"}]}}
        bids = {"bad": {"bid_state_ind": int(createoffers.BidStates.BID_ERROR), "amt_to": "1"}}
        submit = self._run(self._api([], bids), self._template(), state)
        submit.assert_not_called()


if __name__ == "__main__":
    unittest.main()
