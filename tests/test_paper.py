"""Deterministic offline tests for PTESG v1.2 paper trading (no network, no real orders)."""
import io
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import execution  # noqa: E402
import guard  # noqa: E402
import oracle  # noqa: E402
import paper  # noqa: E402
import security  # noqa: E402

# mid = 100.00, spread 4 bps. Buying 5,000 USD fills entirely at 100.02 (2 bps slippage -> PASS).
BIDS = [["99.98", "100"], ["99.50", "1000"], ["98.50", "5000"]]
ASKS = [["100.02", "100"], ["100.50", "1000"], ["101.50", "5000"]]
# Same mid, but very thin top of book: a 5,000 USD buy sweeps into 110 -> huge slippage -> BLOCK.
THIN_BIDS = [["99.98", "10"], ["90.00", "1000"]]
THIN_ASKS = [["100.02", "10"], ["110.00", "1000"]]


def book_at(mid: float, bids=None, asks=None):
    """Build a (bids, asks) book scaled around mid (mid=100 reproduces BIDS/ASKS)."""
    k = mid / 100.0
    b = [[f"{float(p) * k:.6f}", v] for p, v in (bids or BIDS)]
    a = [[f"{float(p) * k:.6f}", v] for p, v in (asks or ASKS)]
    return b, a


NOW = 1_800_000_000


def oracle_report(feed="ETH/USD", price=100.0, age=60, spot=None):
    rnd = {"roundId": 7, "answer": int(round(price * 1e8)), "startedAt": NOW - age, "updatedAt": NOW - age,
           "answeredInRound": 7}
    return oracle.evaluate_round(feed, oracle.FEEDS[feed]["address"], 8, rnd, 3600, now=NOW, spot=spot)


class Market:
    """Mutable offline market: order books, oracle behaviour and mark prices."""

    def __init__(self):
        self.books = {}            # pair -> (bids, asks); default BIDS/ASKS
        self.oracle_price = 100.0  # Chainlink answer for ETH/BTC
        self.oracle_age = 60
        self.oracle_error = None
        self.marks = {}
        self.book_calls = 0
        self.oracle_calls = 0

    def book(self, pair):
        self.book_calls += 1
        b, a = self.books.get(pair, (BIDS, ASKS))
        return b, a, pair

    def oracle(self, feed, spot):
        self.oracle_calls += 1
        if self.oracle_error:
            raise RuntimeError(self.oracle_error)
        return oracle_report(feed, self.oracle_price, self.oracle_age, spot)

    def mark(self, pair):
        if pair not in self.marks:
            raise RuntimeError("no mark")
        return self.marks[pair]


class PaperTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="ptesg-paper-test-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.path = os.path.join(self.tmp, "sub", "ledger.db")
        self.m = Market()
        self._n = 0

    def tick(self):
        self._n += 1
        return f"2026-01-01T00:00:{self._n:02d}+00:00"

    def engine(self, init=True, **cfg):
        e = paper.PaperEngine(self.path, book_fn=self.m.book, oracle_fn=self.m.oracle, mark_fn=self.m.mark,
                              now_fn=self.tick)
        self.addCleanup(e.close)
        if init:
            e.init(**cfg)
        return e


class TestAccount(PaperTestCase):
    def test_init_defaults(self):
        e = self.engine(init=False)
        a = e.init()
        self.assertEqual(a["starting_cash"], 100_000.0)
        self.assertEqual(a["cash"], 100_000.0)
        self.assertEqual(a["fee_bps"], 10.0)
        self.assertEqual(a["max_position_pct"], 25.0)
        self.assertEqual(a["max_order_usd"], 25_000.0)
        self.assertTrue(os.path.exists(self.path))  # parent dir auto-created

    def test_init_custom_and_persistent(self):
        e = self.engine(cash=5_000, fee_bps=25, max_position_pct=40, max_order_usd=1_000)
        e.close()
        e2 = paper.PaperEngine(self.path)
        self.addCleanup(e2.close)
        a = e2.account_dict()
        self.assertEqual((a["starting_cash"], a["fee_bps"], a["max_position_pct"], a["max_order_usd"]),
                         (5_000, 25, 40, 1_000))

    def test_double_init_rejected(self):
        e = self.engine()
        with self.assertRaises(paper.PaperError):
            e.init()

    def test_invalid_config(self):
        e = self.engine(init=False)
        for kw in ({"cash": 0}, {"cash": -1}, {"fee_bps": -1}, {"max_position_pct": 0},
                   {"max_position_pct": 101}, {"max_order_usd": 0}):
            with self.assertRaises(paper.PaperError, msg=str(kw)):
                e.init(**kw)

    def test_uninitialised_ledger(self):
        e = self.engine(init=False)
        for fn in (e.status, e.history, lambda: e.trade("buy", "SOLUSD", 100)):
            with self.assertRaises(paper.PaperError):
                fn()

    def test_reset_wipes_and_keeps_config(self):
        e = self.engine(cash=50_000, fee_bps=20, max_order_usd=10_000)
        e.trade("buy", "SOLUSD", 2_000)
        a = e.reset()
        self.assertEqual((a["starting_cash"], a["cash"], a["fee_bps"], a["max_order_usd"]), (50_000, 50_000, 20, 10_000))
        self.assertEqual(e.history(limit=None), [])
        self.assertEqual(e.status()["positions"], [])

    def test_reset_with_overrides(self):
        e = self.engine()
        a = e.reset(cash=1_234, fee_bps=0)
        self.assertEqual((a["cash"], a["fee_bps"], a["max_position_pct"]), (1_234, 0, 25.0))

    def test_reset_on_fresh_ledger_uses_defaults(self):
        e = self.engine(init=False)
        a = e.reset()
        self.assertEqual(a["cash"], 100_000.0)

    def test_pair_normalisation(self):
        self.assertEqual(paper.normalize_pair("xbt/usd"), "BTCUSD")
        self.assertEqual(paper.normalize_pair("sol-usd"), "SOLUSD")
        with self.assertRaises(paper.PaperError):
            paper.normalize_pair("ETHEUR")
        with self.assertRaises(paper.PaperError):
            paper.normalize_pair("USD")
        self.assertEqual(paper.oracle_feed_for("ETHUSD"), "ETH/USD")
        self.assertEqual(paper.oracle_feed_for("BTCUSD"), "BTC/USD")
        self.assertIsNone(paper.oracle_feed_for("SOLUSD"))


class TestBuySell(PaperTestCase):
    def test_buy_fills_at_vwap_not_mid_with_fee(self):
        e = self.engine()
        r = e.trade("buy", "SOLUSD", 5_000)
        self.assertEqual(r["status"], "FILLED")
        self.assertAlmostEqual(r["fill_price"], 100.02)
        self.assertAlmostEqual(r["mid_price"], 100.0)
        self.assertNotEqual(r["fill_price"], r["mid_price"])
        qty = 5_000 / 100.02
        self.assertAlmostEqual(r["base_qty"], qty, places=9)
        self.assertAlmostEqual(r["notional_usd"], 5_000.0, places=6)
        self.assertAlmostEqual(r["fee_usd"], 5.0, places=6)  # 10 bps of 5,000
        self.assertAlmostEqual(r["slippage_bps"], 2.0, places=6)
        self.assertAlmostEqual(r["slippage_usd"], 0.02 * qty, places=9)
        self.assertAlmostEqual(r["cash_after"], 100_000 - 5_005.0, places=6)
        self.assertEqual((r["exec_verdict"], r["oracle_verdict"]), ("PASS", "N/A"))
        self.assertFalse(r["allowed_warn"])
        self.assertAlmostEqual(r["position_after"]["avg_entry"], 100.02, places=9)
        # journal row carries everything
        h = e.history()[0]
        for k in ("ts_utc", "pair", "side", "notional_usd", "base_qty", "mid_price", "fill_price", "slippage_bps",
                  "fee_usd", "exec_verdict", "oracle_verdict", "status", "reason"):
            self.assertIn(k, h)
        self.assertEqual((h["pair"], h["side"], h["status"]), ("SOLUSD", "buy", "FILLED"))
        self.assertTrue(h["ts_utc"].endswith("+00:00"))
        self.assertEqual(h["execution"]["verdict"], "PASS")

    def test_custom_fee_bps(self):
        e = self.engine(fee_bps=50)
        r = e.trade("buy", "SOLUSD", 4_000)
        self.assertAlmostEqual(r["fee_usd"], 20.0, places=6)
        self.assertAlmostEqual(r["cash_after"], 100_000 - 4_020.0, places=6)

    def test_zero_fee(self):
        e = self.engine(fee_bps=0)
        self.assertEqual(e.trade("buy", "SOLUSD", 4_000)["fee_usd"], 0.0)

    def test_weighted_average_entry_across_buys(self):
        e = self.engine()
        e.trade("buy", "SOLUSD", 5_000)                      # @100.02
        self.m.books["SOLUSD"] = book_at(120.0)              # asks start at 120.024
        r2 = e.trade("buy", "SOLUSD", 3_000)
        p1, p2 = 100.02, 120.024
        q1, q2 = 5_000 / p1, 3_000 / p2
        self.assertAlmostEqual(r2["fill_price"], p2, places=6)
        self.assertAlmostEqual(r2["position_after"]["qty"], q1 + q2, places=9)
        self.assertAlmostEqual(r2["position_after"]["avg_entry"], 8_000 / (q1 + q2), places=6)
        # simple mean would differ: confirm it is quantity-weighted
        self.assertNotAlmostEqual(r2["position_after"]["avg_entry"], (p1 + p2) / 2, places=3)

    def test_partial_and_full_sell_exact_realized_pnl_and_win_rate(self):
        e = self.engine()
        b = e.trade("buy", "SOLUSD", 5_000)
        q = b["base_qty"]
        cost = 5_000 + 5.0  # notional + entry fee (capitalised)
        # --- partial sell at a profit: best bid 109.978
        self.m.books["SOLUSD"] = book_at(110.0)
        s1 = e.trade("sell", "SOLUSD", q / 2, in_base=True)
        self.assertEqual(s1["status"], "FILLED")
        p_bid = 99.98 * 1.10
        n1 = (q / 2) * p_bid
        self.assertAlmostEqual(s1["fill_price"], p_bid, places=6)
        self.assertAlmostEqual(s1["notional_usd"], n1, places=5)
        self.assertAlmostEqual(s1["fee_usd"], n1 * 0.001, places=6)
        self.assertAlmostEqual(s1["realized_pnl"], n1 - n1 * 0.001 - cost / 2, places=5)
        self.assertGreater(s1["realized_pnl"], 0)
        self.assertAlmostEqual(s1["position_after"]["qty"], q / 2, places=9)
        self.assertAlmostEqual(s1["position_after"]["avg_entry"], 100.02, places=9)  # avg entry unchanged by a sell
        # --- full close at a loss: market collapses to 80
        self.m.books["SOLUSD"] = book_at(80.0)
        s2 = e.trade("sell", "SOLUSD", None, sell_all=True)
        n2 = (q / 2) * 99.98 * 0.80
        self.assertEqual(s2["status"], "FILLED")
        self.assertAlmostEqual(s2["realized_pnl"], n2 - n2 * 0.001 - cost / 2, places=5)
        self.assertLess(s2["realized_pnl"], 0)
        self.assertIsNone(s2["position_after"])
        st = e.status()
        self.assertEqual(st["positions"], [])
        self.assertEqual((st["closed_sells"], st["winning_sells"]), (2, 1))
        self.assertAlmostEqual(st["win_rate_pct"], 50.0)
        self.assertAlmostEqual(st["realized_pnl"], s1["realized_pnl"] + s2["realized_pnl"], places=6)
        # flat book: equity == start + realized; fees = 3 fills
        self.assertAlmostEqual(st["equity"], 100_000 + st["realized_pnl"], places=6)
        self.assertAlmostEqual(st["fees_paid"], 5.0 + s1["fee_usd"] + s2["fee_usd"], places=6)

    def test_sell_by_usd_notional(self):
        e = self.engine()
        e.trade("buy", "SOLUSD", 5_000)
        r = e.trade("sell", "SOLUSD", 1_000)
        self.assertEqual(r["status"], "FILLED")
        self.assertAlmostEqual(r["notional_usd"], 1_000.0, places=6)
        self.assertAlmostEqual(r["base_qty"], 1_000 / 99.98, places=9)
        self.assertAlmostEqual(r["fee_usd"], 1.0, places=6)

    def test_sell_all_leaves_no_dust(self):
        e = self.engine()
        e.trade("buy", "SOLUSD", 3_333.33)
        r = e.trade("sell", "SOLUSD", sell_all=True)
        self.assertIsNone(r["position_after"])
        self.assertEqual(e.status()["positions"], [])

    def test_equity_identity(self):
        """equity - starting cash == realized + unrealized, with fees capitalised."""
        e = self.engine()
        e.trade("buy", "SOLUSD", 5_000)
        e.trade("buy", "ADAUSD", 3_000)
        self.m.books["SOLUSD"] = book_at(105.0)
        e.trade("sell", "SOLUSD", 1_000)
        self.m.marks = {"SOLUSD": 107.0, "ADAUSD": 96.0}
        s = e.status()
        self.assertAlmostEqual(s["equity"] - 100_000, s["realized_pnl"] + s["unrealized_pnl"], places=6)

    def test_slippage_cost_accumulates(self):
        e = self.engine()
        r = e.trade("buy", "SOLUSD", 5_000)
        self.assertAlmostEqual(e.status()["slippage_cost_usd"], r["slippage_usd"], places=9)
        self.assertGreater(r["slippage_usd"], 0)

    def test_btc_alias_shares_position(self):
        e = self.engine()
        e.trade("buy", "XBTUSD", 2_000)
        r = e.trade("buy", "btc/usd", 2_000)
        self.assertEqual(len(e.status()["positions"]), 1)
        self.assertEqual(r["pair"], "BTCUSD")

    def test_invalid_orders(self):
        e = self.engine()
        for args, kw in ((("hold", "SOLUSD", 10), {}), (("buy", "SOLUSD", 0), {}), (("buy", "SOLUSD", -5), {}),
                         (("buy", "SOLUSD", None), {}), (("buy", "SOLUSD", 10), {"in_base": True}),
                         (("buy", "SOLUSD", 10), {"sell_all": True})):
            with self.assertRaises(paper.PaperError, msg=str((args, kw))):
                e.trade(*args, **kw)


class TestGuardGating(PaperTestCase):
    def assert_untouched(self, e, cash=100_000.0):
        s = e.status(record_snapshot=False)
        self.assertEqual(s["cash"], cash)
        self.assertEqual(s["positions"], [])

    def test_execution_block_rejects_and_logs(self):
        self.m.books["SOLUSD"] = (THIN_BIDS, THIN_ASKS)
        e = self.engine()
        r = e.trade("buy", "SOLUSD", 5_000)
        self.assertEqual(r["status"], "BLOCKED")
        self.assertEqual(r["exec_verdict"], "BLOCK")
        self.assertFalse(r["filled"])
        self.assertIn("slippage", r["reason"])
        self.assert_untouched(e)
        h = e.history()[0]
        self.assertEqual(h["status"], "BLOCKED")
        self.assertEqual(h["fee_usd"], 0)           # nothing executed
        self.assertGreater(h["slippage_bps"], 75)   # metrics still journaled
        self.assertIsNotNone(h["fill_price"])
        self.assertEqual(h["execution"]["verdict"], "BLOCK")
        self.assertEqual(e.status()["orders"], {"filled": 0, "blocked": 1, "rejected": 0})
        # allow-warn must never override a BLOCK
        r2 = e.trade("buy", "SOLUSD", 5_000, allow_warn=True)
        self.assertEqual(r2["status"], "BLOCKED")

    def test_partial_depth_blocks(self):
        self.m.books["SOLUSD"] = ([["99.98", "1"]], [["100.02", "1"]])
        e = self.engine()
        r = e.trade("buy", "SOLUSD", 5_000)
        self.assertEqual(r["status"], "BLOCKED")
        self.assertIn("insufficient visible depth", r["reason"])

    def test_oracle_block_rejects_and_logs(self):
        self.m.oracle_price = 90.0  # spot 100 vs oracle 90 -> ~1111 bps divergence
        e = self.engine()
        r = e.trade("buy", "ETHUSD", 5_000)
        self.assertEqual(r["status"], "BLOCKED")
        self.assertEqual((r["exec_verdict"], r["oracle_verdict"]), ("PASS", "BLOCK"))
        self.assertIn("divergence", r["reason"])
        self.assert_untouched(e)
        h = e.history()[0]
        self.assertEqual(h["oracle"]["verdict"], "BLOCK")
        self.assertEqual(h["oracle_verdict"], "BLOCK")

    def test_stale_oracle_blocks(self):
        self.m.oracle_age = 8_000  # > 2x heartbeat
        e = self.engine()
        r = e.trade("buy", "BTCUSD", 5_000)
        self.assertEqual(r["status"], "BLOCKED")
        self.assertIn("stale", r["reason"])
        self.assertEqual(r["oracle"]["feed"], "BTC/USD")

    def test_oracle_pass_fills_and_oracle_spot_is_book_mid(self):
        e = self.engine()
        r = e.trade("buy", "ETHUSD", 5_000)
        self.assertEqual(r["status"], "FILLED")
        self.assertEqual(r["oracle_verdict"], "PASS")
        self.assertAlmostEqual(r["oracle"]["spot"], 100.0)
        self.assertEqual(self.m.oracle_calls, 1)

    def test_no_oracle_for_unsupported_pairs(self):
        e = self.engine()
        r = e.trade("buy", "SOLUSD", 1_000)
        self.assertEqual(r["oracle_verdict"], "N/A")
        self.assertEqual(self.m.oracle_calls, 0)

    def test_oracle_unavailable_fails_closed(self):
        self.m.oracle_error = "rpc down"
        e = self.engine()
        r = e.trade("buy", "ETHUSD", 5_000)
        self.assertEqual(r["status"], "REJECTED")
        self.assertEqual(r["oracle_verdict"], "ERROR")
        self.assertIn("rpc down", r["reason"])
        self.assert_untouched(e)

    def test_execution_warn_rejected_by_default_and_allowed_with_flag(self):
        e = self.engine()
        r = e.trade("buy", "SOLUSD", 20_000)  # sweeps into 100.50 -> ~26 bps slippage -> WARN
        self.assertEqual(r["exec_verdict"], "WARN")
        self.assertEqual(r["status"], "REJECTED")
        self.assertIn("--allow-warn", r["reason"])
        self.assertFalse(r["allowed_warn"])
        self.assert_untouched(e)
        r2 = e.trade("buy", "SOLUSD", 20_000, allow_warn=True)
        self.assertEqual(r2["status"], "FILLED")
        self.assertTrue(r2["allowed_warn"])
        self.assertGreater(r2["slippage_bps"], 15)
        self.assertLess(r2["slippage_bps"], 75)
        h = e.history()[0]
        self.assertTrue(h["allowed_warn"])
        self.assertIn("overridden", h["reason"])
        self.assertEqual(e.history()[1]["status"], "REJECTED")

    def test_allow_warn_not_logged_when_verdict_is_pass(self):
        e = self.engine()
        r = e.trade("buy", "SOLUSD", 1_000, allow_warn=True)
        self.assertEqual(r["status"], "FILLED")
        self.assertFalse(r["allowed_warn"])

    def test_oracle_warn_rejected_then_allowed(self):
        self.m.oracle_price = 99.4  # |100-99.4|/99.4 = ~60 bps -> WARN
        e = self.engine()
        r = e.trade("buy", "ETHUSD", 5_000)
        self.assertEqual((r["exec_verdict"], r["oracle_verdict"]), ("PASS", "WARN"))
        self.assertEqual(r["status"], "REJECTED")
        r2 = e.trade("buy", "ETHUSD", 5_000, allow_warn=True)
        self.assertEqual(r2["status"], "FILLED")
        self.assertTrue(r2["allowed_warn"])

    def test_journal_is_append_only(self):
        e = self.engine()
        e.trade("buy", "SOLUSD", 1_000)
        with self.assertRaises(sqlite3.Error):
            e.conn.execute("UPDATE trades SET status='BLOCKED'")
        with self.assertRaises(sqlite3.Error):
            e.conn.execute("DELETE FROM trades")
        self.assertEqual(len(e.history(limit=None)), 1)


class TestRiskCaps(PaperTestCase):
    def test_insufficient_cash(self):
        e = self.engine(cash=1_000, max_position_pct=100)
        r = e.trade("buy", "SOLUSD", 1_000)  # notional + fee > cash
        self.assertEqual(r["status"], "REJECTED")
        self.assertIn("insufficient cash", r["reason"])
        self.assertEqual(e.status()["cash"], 1_000)
        self.assertEqual(self.m.book_calls, 0)  # rejected before touching the network
        self.assertEqual(e.trade("buy", "SOLUSD", 990)["status"], "FILLED")

    def test_insufficient_cash_second_order(self):
        e = self.engine(cash=1_000, max_position_pct=100)
        self.assertEqual(e.trade("buy", "SOLUSD", 999)["status"], "FILLED")
        self.assertEqual(e.trade("buy", "SOLUSD", 10)["status"], "REJECTED")

    def test_naked_short_rejected(self):
        e = self.engine()
        r = e.trade("sell", "SOLUSD", 100)
        self.assertEqual(r["status"], "REJECTED")
        self.assertIn("no open SOLUSD position", r["reason"])
        r2 = e.trade("sell", "SOLUSD", sell_all=True)
        self.assertEqual(r2["status"], "REJECTED")
        self.assertEqual(self.m.book_calls, 0)

    def test_insufficient_position_base(self):
        e = self.engine()
        b = e.trade("buy", "SOLUSD", 1_000)
        r = e.trade("sell", "SOLUSD", b["base_qty"] * 1.01, in_base=True)
        self.assertEqual(r["status"], "REJECTED")
        self.assertIn("insufficient position", r["reason"])
        self.assertAlmostEqual(e.status()["positions"][0]["qty"], b["base_qty"], places=9)

    def test_insufficient_position_usd(self):
        e = self.engine()
        e.trade("buy", "SOLUSD", 1_000)
        r = e.trade("sell", "SOLUSD", 2_000)  # worth more than the ~1,000 held
        self.assertEqual(r["status"], "REJECTED")
        self.assertIn("insufficient position", r["reason"])
        self.assertEqual(e.history()[0]["status"], "REJECTED")

    def test_cross_pair_position_not_sellable(self):
        e = self.engine()
        e.trade("buy", "SOLUSD", 1_000)
        self.assertEqual(e.trade("sell", "ADAUSD", 100)["status"], "REJECTED")

    def test_max_single_order_cap(self):
        e = self.engine()  # default cap 25,000
        r = e.trade("buy", "SOLUSD", 25_000.01)
        self.assertEqual(r["status"], "REJECTED")
        self.assertIn("single-order cap", r["reason"])
        self.assertEqual(self.m.book_calls, 0)

    def test_custom_order_cap_applies_to_sells_too(self):
        e = self.engine(max_order_usd=2_000, max_position_pct=100)
        self.assertEqual(e.trade("buy", "SOLUSD", 2_000)["status"], "FILLED")
        e.trade("buy", "SOLUSD", 1_500)
        self.assertEqual(e.trade("sell", "SOLUSD", 2_500)["status"], "REJECTED")
        b = e.trade("sell", "SOLUSD", None, sell_all=True)  # ~3,500 proceeds via base-size path -> cap on realised notional
        self.assertEqual(b["status"], "REJECTED")
        self.assertIn("single-order cap", b["reason"])

    def test_max_position_concentration(self):
        e = self.engine(max_position_pct=8)
        self.assertEqual(e.trade("buy", "SOLUSD", 5_000)["status"], "FILLED")  # ~5%
        r = e.trade("buy", "SOLUSD", 5_000)                                      # -> ~10% of equity
        self.assertEqual(r["status"], "REJECTED")
        self.assertIn("concentration", r["reason"])
        self.assertEqual(e.status()["orders"]["filled"], 1)
        # a different pair is judged on its own concentration
        self.assertEqual(e.trade("buy", "ADAUSD", 5_000)["status"], "FILLED")

    def test_concentration_default_25pct(self):
        e = self.engine()
        self.assertEqual(e.trade("buy", "SOLUSD", 15_000, allow_warn=True)["status"], "FILLED")  # ~15%
        r = e.trade("buy", "SOLUSD", 15_000, allow_warn=True)                                      # ~30%
        self.assertEqual(r["status"], "REJECTED")
        self.assertIn("concentration", r["reason"])

    def test_sells_ignore_concentration(self):
        e = self.engine(max_position_pct=100)
        e.trade("buy", "SOLUSD", 5_000)
        e.conn.execute("UPDATE account SET max_position_pct=1")  # tighten after the fact
        self.assertEqual(e.trade("sell", "SOLUSD", 1_000)["status"], "FILLED")


class TestStatus(PaperTestCase):
    def test_mark_to_market_and_unrealized(self):
        e = self.engine()
        b = e.trade("buy", "SOLUSD", 5_000)
        q = b["base_qty"]
        self.m.marks["SOLUSD"] = 110.0
        s = e.status()
        p = s["positions"][0]
        self.assertAlmostEqual(p["market_value"], q * 110.0, places=6)
        self.assertAlmostEqual(p["cost_basis"], 5_005.0, places=6)
        self.assertAlmostEqual(p["unrealized_pnl"], q * 110.0 - 5_005.0, places=6)
        self.assertAlmostEqual(p["unrealized_pct"], (q * 110.0 - 5_005.0) / 5_005.0 * 100, places=6)
        self.assertEqual(p["mark_source"], "live")
        self.assertAlmostEqual(s["cash"], 100_000 - 5_005.0, places=6)
        self.assertAlmostEqual(s["positions_value"], q * 110.0, places=6)
        self.assertAlmostEqual(s["equity"], s["cash"] + q * 110.0, places=6)
        self.assertAlmostEqual(s["unrealized_pnl"], p["unrealized_pnl"], places=6)
        self.assertAlmostEqual(s["total_return_pct"], (s["equity"] - 100_000) / 100_000 * 100, places=9)
        self.assertEqual(s["realized_pnl"], 0)
        self.assertIsNone(s["win_rate_pct"])
        self.assertAlmostEqual(s["fees_paid"], 5.0, places=6)
        self.assertAlmostEqual(p["weight_pct"], q * 110.0 / s["equity"] * 100, places=6)

    def test_high_water_mark_and_drawdown(self):
        e = self.engine()
        b = e.trade("buy", "SOLUSD", 5_000)
        q, cash = b["base_qty"], 100_000 - 5_005.0
        self.m.marks["SOLUSD"] = 120.0
        s1 = e.status()
        hwm = cash + q * 120.0
        self.assertAlmostEqual(s1["high_water_mark"], hwm, places=6)
        self.assertAlmostEqual(s1["current_drawdown_pct"], 0.0, places=9)
        self.m.marks["SOLUSD"] = 80.0
        s2 = e.status()
        dd = (hwm - (cash + q * 80.0)) / hwm * 100
        self.assertAlmostEqual(s2["high_water_mark"], hwm, places=6)
        self.assertAlmostEqual(s2["current_drawdown_pct"], dd, places=6)
        self.assertAlmostEqual(s2["max_drawdown_pct"], dd, places=6)
        self.m.marks["SOLUSD"] = 100.0  # partial recovery: current dd shrinks, max dd persists
        s3 = e.status()
        self.assertAlmostEqual(s3["current_drawdown_pct"], (hwm - (cash + q * 100.0)) / hwm * 100, places=6)
        self.assertAlmostEqual(s3["max_drawdown_pct"], dd, places=6)
        self.assertLess(s3["current_drawdown_pct"], s3["max_drawdown_pct"])
        self.m.marks["SOLUSD"] = 130.0  # new high
        s4 = e.status()
        self.assertAlmostEqual(s4["high_water_mark"], cash + q * 130.0, places=6)
        self.assertEqual(s4["current_drawdown_pct"], 0.0)
        self.assertAlmostEqual(s4["max_drawdown_pct"], dd, places=6)

    def test_drawdown_persists_across_engines(self):
        e = self.engine()
        e.trade("buy", "SOLUSD", 5_000)
        self.m.marks["SOLUSD"] = 150.0
        e.status()
        self.m.marks["SOLUSD"] = 50.0
        dd = e.status()["max_drawdown_pct"]
        e.close()
        e2 = self.engine(init=False)
        self.m.marks["SOLUSD"] = 100.0
        self.assertAlmostEqual(e2.status()["max_drawdown_pct"], dd, places=9)

    def test_no_snapshot_flag_does_not_record(self):
        e = self.engine()
        e.trade("buy", "SOLUSD", 5_000)
        self.m.marks["SOLUSD"] = 150.0
        e.status(record_snapshot=False)
        self.m.marks["SOLUSD"] = 100.0
        self.assertEqual(e.status(record_snapshot=False)["high_water_mark"], 100_000.0)  # init equity; 150 never recorded

    def test_mark_failure_falls_back_to_last_known(self):
        e = self.engine()
        e.trade("buy", "SOLUSD", 5_000)  # no mark configured -> mark_fn raises
        p = e.status()["positions"][0]
        self.assertEqual(p["mark_source"], "last-known")
        self.assertAlmostEqual(p["mark"], 100.0)  # last known = fill-time mid

    def test_empty_account_status(self):
        s = self.engine().status()
        self.assertEqual((s["equity"], s["total_return_pct"], s["max_drawdown_pct"]), (100_000.0, 0.0, 0.0))
        self.assertIsNone(s["unrealized_pct"])

    def test_history_filters_and_order(self):
        e = self.engine()
        e.trade("buy", "SOLUSD", 1_000)                         # 1 FILLED
        e.trade("sell", "ADAUSD", 100)                          # 2 REJECTED
        self.m.books["XRPUSD"] = (THIN_BIDS, THIN_ASKS)
        e.trade("buy", "XRPUSD", 5_000)                         # 3 BLOCKED
        e.trade("buy", "SOLUSD", 1_000)                         # 4 FILLED
        allh = e.history(limit=None)
        self.assertEqual([h["id"] for h in allh], [4, 3, 2, 1])
        self.assertEqual([h["id"] for h in e.history(limit=2)], [4, 3])
        self.assertEqual([h["status"] for h in e.history(blocked_only=True)], ["BLOCKED", "REJECTED"])
        self.assertEqual(len(e.history()), 4)
        self.assertEqual(e.status()["orders"], {"filled": 2, "blocked": 1, "rejected": 1})


def run_cli(argv, book=(BIDS, ASKS), check=None):
    """Run guard.main in-process with all network entry points mocked; returns (code, stdout, stderr)."""
    out, err = io.StringIO(), io.StringIO()

    def fake_depth(pair, count=500, timeout=15.0):
        return book[0], book[1], pair

    def fake_oracle(feed, spot=None, **kw):
        return check(feed, spot) if check else oracle_report(feed, 100.0, 60, spot)

    with mock.patch.object(execution, "fetch_kraken_depth", fake_depth), \
            mock.patch.object(oracle, "check_feed", fake_oracle), \
            redirect_stdout(out), redirect_stderr(err):
        code = guard.main(argv)
    return code, out.getvalue(), err.getvalue()


class TestPaperCLI(PaperTestCase):
    def cli(self, *args, **kw):
        return run_cli(["paper", *args, "--ledger", self.path], **kw)

    def test_full_json_flow(self):
        code, out, _ = self.cli("init", "--cash", "50000", "--fee-bps", "20", "--max-order-usd", "10000", "--json")
        self.assertEqual(code, 0)
        a = json.loads(out)
        self.assertEqual((a["starting_cash"], a["fee_bps"], a["max_order_usd"], a["max_position_pct"]),
                         (50_000, 20, 10_000, 25.0))

        code, out, _ = self.cli("buy", "SOLUSD", "5000", "--json")
        self.assertEqual(code, 0)
        r = json.loads(out)
        self.assertEqual(r["status"], "FILLED")
        self.assertAlmostEqual(r["fill_price"], 100.02)
        self.assertAlmostEqual(r["fee_usd"], 10.0, places=6)  # 20 bps
        self.assertEqual(r["execution"]["verdict"], "PASS")

        code, out, _ = self.cli("status", "--json")
        self.assertEqual(code, 0)
        s = json.loads(out)
        self.assertEqual(s["positions"][0]["pair"], "SOLUSD")
        self.assertAlmostEqual(s["positions"][0]["mark"], 100.0)  # mocked book mid
        self.assertEqual(s["orders"]["filled"], 1)

        code, out, _ = self.cli("sell", "SOLUSD", "--all", "--json")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["status"], "FILLED")

        code, out, _ = self.cli("history", "--json")
        h = json.loads(out)
        self.assertEqual(h["count"], 2)
        self.assertEqual([x["side"] for x in h["entries"]], ["sell", "buy"])

    def test_blocked_order_exit_code_2(self):
        self.cli("init")
        code, out, _ = self.cli("buy", "SOLUSD", "5000", "--json", book=(THIN_BIDS, THIN_ASKS))
        self.assertEqual(code, 2)
        r = json.loads(out)
        self.assertEqual((r["status"], r["exec_verdict"]), ("BLOCKED", "BLOCK"))
        code, out, _ = self.cli("history", "--blocked-only", "--json")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["count"], 1)
        code, text, _ = self.cli("buy", "SOLUSD", "5000", book=(THIN_BIDS, THIN_ASKS))
        self.assertEqual(code, 2)
        self.assertIn("[BLOCKED]", text)

    def test_oracle_block_exit_code_2(self):
        self.cli("init")
        code, out, _ = self.cli("buy", "ETHUSD", "5000", "--json", check=lambda f, s: oracle_report(f, 50.0, 60, s))
        self.assertEqual(code, 2)
        self.assertEqual(json.loads(out)["oracle_verdict"], "BLOCK")

    def test_warn_needs_allow_warn_flag(self):
        self.cli("init")
        code, out, _ = self.cli("buy", "SOLUSD", "20000", "--json")
        self.assertEqual(code, 2)
        self.assertEqual(json.loads(out)["status"], "REJECTED")
        code, out, _ = self.cli("buy", "SOLUSD", "20000", "--allow-warn", "--json")
        self.assertEqual(code, 0)
        r = json.loads(out)
        self.assertEqual((r["status"], r["allowed_warn"]), ("FILLED", True))

    def test_risk_rejection_exit_code_2(self):
        self.cli("init", "--cash", "1000")
        code, out, _ = self.cli("buy", "SOLUSD", "5000", "--json")
        self.assertEqual(code, 2)
        self.assertIn("insufficient cash", json.loads(out)["reason"])

    def test_reset_cli(self):
        self.cli("init", "--cash", "1000")
        self.cli("buy", "SOLUSD", "100")
        code, out, _ = self.cli("reset", "--json")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["cash"], 1000)
        code, out, _ = self.cli("history", "--json")
        self.assertEqual(json.loads(out)["count"], 0)

    def test_error_exit_code_1(self):
        code, _, err = self.cli("status")
        self.assertEqual(code, 1)
        self.assertIn("not initialised", err)
        self.cli("init")
        code, _, err = self.cli("init")
        self.assertEqual(code, 1)
        self.assertIn("already initialised", err)
        code, _, err = self.cli("sell", "SOLUSD")
        self.assertEqual(code, 1)
        self.assertIn("AMOUNT", err)
        code, _, err = self.cli("buy", "SOLEUR", "100")
        self.assertEqual(code, 1)

    def test_text_output(self):
        self.cli("init")
        code, out, _ = self.cli("buy", "SOLUSD", "5000")
        self.assertEqual(code, 0)
        self.assertIn("[FILLED]", out)
        self.assertIn("VWAP", out)
        code, out, _ = self.cli("status")
        self.assertIn("PAPER STATUS", out)
        self.assertIn("high-water mark", out)
        code, out, _ = self.cli("history")
        self.assertIn("PAPER HISTORY", out)

    def test_existing_subcommands_still_registered(self):
        p = guard.build_parser()
        for argv in (["execution"], ["oracle"], ["scan-url", "https://example.com"], ["scan-repo", "."], ["demo"],
                     ["check-7702", "--file", "x"], ["check-permit", "--file", "x"]):
            self.assertTrue(callable(p.parse_args(argv).func), argv)

    def test_subprocess_end_to_end_offline(self):
        """Real script invocation; only network-free paths (init, status, naked-short rejection, history)."""
        script = os.path.join(ROOT, "guard.py")

        def run(*a):
            return subprocess.run([sys.executable, script, "paper", *a, "--ledger", self.path, "--json"],
                                  capture_output=True, text=True, timeout=60)

        self.assertEqual(run("init", "--cash", "2500").returncode, 0)
        p = run("sell", "SOLUSD", "100")
        self.assertEqual(p.returncode, 2)
        self.assertEqual(json.loads(p.stdout)["status"], "REJECTED")
        p = run("status")
        self.assertEqual(p.returncode, 0)
        self.assertEqual(json.loads(p.stdout)["equity"], 2500)
        p = run("history", "--all", "--blocked-only")
        self.assertEqual(json.loads(p.stdout)["count"], 1)


class TestSelfScan(unittest.TestCase):
    def test_scan_repo_still_pass_with_paper_files(self):
        self.assertTrue(os.path.exists(os.path.join(ROOT, "paper.py")))
        self.assertTrue(os.path.exists(os.path.join(ROOT, "tests", "test_paper.py")))
        r = security.scan_repo(ROOT)
        self.assertEqual(r.verdict, "PASS", [(f.code, f.location) for f in r.findings if f.severity != "INFO"])
        self.assertEqual([f for f in r.findings if f.severity in ("WARN", "BLOCK")], [])
        self.assertEqual(security.scan_repo(ROOT, exclude_tests=True).verdict, "PASS")

    def test_scan_repo_cli_pass_exit_0(self):
        out = io.StringIO()
        with redirect_stdout(out):
            code = guard.main(["scan-repo", ROOT, "--json"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out.getvalue())["verdict"], "PASS")

    def test_paper_module_has_no_live_trading_surface(self):
        with open(os.path.join(ROOT, "paper.py"), encoding="utf-8") as fh:
            src = fh.read()
        for needle in ("urllib", "requests", "socket", "subprocess", "web3", "ccxt"):
            self.assertNotIn(needle, src)


if __name__ == "__main__":
    unittest.main()
