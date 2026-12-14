"""Deterministic offline tests for PTESG v1.3 backtester (no network, no real orders)."""
import io
import json
import math
import os
import random
import statistics
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import backtest  # noqa: E402
import guard  # noqa: E402
import security  # noqa: E402
from backtest import BUY, SELL, Signal  # noqa: E402

T0 = 1_700_000_000
HOUR = 3600


def make_candles(closes, opens=None, step=HOUR, start=T0):
    """Candles whose open differs from the previous close, so fills at open vs close are distinguishable."""
    out = []
    for i, c in enumerate(closes):
        o = opens[i] if opens is not None else (closes[i - 1] * 1.001 if i else c)
        out.append(backtest.Candle(start + i * step, o, max(o, c) * 1.002, min(o, c) * 0.998, c, 10.0))
    return out


def wave(n=240):
    return [100.0 + 15.0 * math.sin(i / 6.0) + 0.05 * i for i in range(n)]


def flat(n=60, price=100.0):
    return make_candles([price] * n, opens=[price] * n)


class Scripted(backtest.Strategy):
    """Emits scripted signals: plan is {bar_index: Signal} or a callable(bar_index) -> Signal | None."""
    name = "scripted"

    def __init__(self, plan):
        self.plan = plan
        self.i = -1

    def update(self, candle):
        self.i += 1
        return self.plan(self.i) if callable(self.plan) else self.plan.get(self.i)


def forbid_constant(name):
    raise ValueError(f"non-finite JSON constant {name}")


def strict_loads(text):
    return json.loads(text, parse_constant=forbid_constant)


def run(candles, strategy, **kw):
    kw.setdefault("max_drawdown_pct", None)
    return backtest.run_backtest(candles, strategy, **kw)


class FakeResp:
    def __init__(self, payload):
        self.body = json.dumps(payload).encode("utf-8")

    def read(self):
        return self.body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def kraken_payload(rows, key="XXBTZUSD"):
    return {"error": [], "result": {key: rows, "last": rows[-1][0] if rows else 0}}


def krow(ts, o, h, l, c, v="1.5"):
    return [ts, str(o), str(h), str(l), str(c), str(c), v, 10]


class TestLoaders(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def path(self, name, text):
        p = os.path.join(self.tmp.name, name)
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(text)
        return p

    def test_normalize_pair(self):
        self.assertEqual(backtest.normalize_pair("btc/usd"), "BTCUSD")
        self.assertEqual(backtest.normalize_pair(" SOL-usd "), "SOLUSD")
        self.assertEqual(backtest.normalize_pair("eth_usd"), "ETHUSD")
        for bad in ("", "BT", "BTC&USD", "a" * 30, "BTC/USD?x=1"):
            with self.assertRaises(ValueError):
                backtest.normalize_pair(bad)
        with self.assertRaises(ValueError):
            backtest.normalize_pair(None)

    def test_validate_interval(self):
        for ok in (1, 5, 15, 30, 60, 240, 1440, 10080, 21600):
            self.assertEqual(backtest.validate_interval(ok), ok)
        for bad in (0, 2, 61, -60, 1.5, "60", None, True):
            with self.assertRaises(ValueError):
                backtest.validate_interval(bad)

    def test_fetch_builds_public_get_request_and_parses(self):
        rows = [krow(T0 + i * 86400, 100 + i, 110 + i, 90 + i, 105 + i) for i in range(5)]
        seen = {}

        def fake_urlopen(req, timeout=None):
            seen["url"], seen["method"], seen["data"], seen["timeout"] = req.full_url, req.get_method(), req.data, timeout
            return FakeResp(kraken_payload(rows))

        with mock.patch("urllib.request.urlopen", fake_urlopen), mock.patch("backtest.time.time", return_value=T0 + 10 * 86400):
            cs = backtest.fetch_kraken_ohlc("btc/usd", interval=1440, since=123, timeout=7.5)
        self.assertTrue(seen["url"].startswith("https://api.kraken.com/0/public/OHLC?"))
        self.assertIn("pair=BTCUSD", seen["url"])
        self.assertIn("interval=1440", seen["url"])
        self.assertIn("since=123", seen["url"])
        self.assertEqual((seen["method"], seen["data"], seen["timeout"]), ("GET", None, 7.5))
        self.assertEqual(len(cs), 5)
        self.assertIsInstance(cs[0], backtest.Candle)
        self.assertEqual((cs[0].ts, cs[0].open, cs[0].high, cs[0].low, cs[0].close, cs[0].volume), (T0, 100.0, 110.0, 90.0, 105.0, 1.5))

    def test_fetch_drops_still_forming_last_bar(self):
        rows = [krow(T0 + i * 3600, 100, 101, 99, 100) for i in range(4)]
        now = T0 + 3 * 3600 + 600  # the last bar opened 10 minutes ago: not final yet
        with mock.patch("urllib.request.urlopen", lambda req, timeout=None: FakeResp(kraken_payload(rows))), \
                mock.patch("backtest.time.time", return_value=now):
            self.assertEqual(len(backtest.fetch_kraken_ohlc("BTCUSD", 60)), 3)
            self.assertEqual(len(backtest.fetch_kraken_ohlc("BTCUSD", 60, drop_incomplete=False)), 4)

    def test_fetch_sorts_and_dedupes(self):
        rows = [krow(T0 + 7200, 3, 4, 2, 3), krow(T0, 1, 2, 1, 1), krow(T0 + 3600, 2, 3, 1, 2), krow(T0, 9, 9, 9, 9)]
        with mock.patch("urllib.request.urlopen", lambda req, timeout=None: FakeResp(kraken_payload(rows))):
            cs = backtest.fetch_kraken_ohlc("BTCUSD", 60, drop_incomplete=False)
        self.assertEqual([c.ts for c in cs], [T0, T0 + 3600, T0 + 7200])
        self.assertEqual(cs[0].open, 9.0)  # the last duplicate wins

    def test_fetch_errors(self):
        with mock.patch("urllib.request.urlopen", lambda req, timeout=None: FakeResp({"error": ["EQuery:Unknown asset pair"]})):
            with self.assertRaisesRegex(RuntimeError, "Kraken API error"):
                backtest.fetch_kraken_ohlc("BTCUSD", 60)
        with mock.patch("urllib.request.urlopen", lambda req, timeout=None: FakeResp({"error": [], "result": {}})):
            with self.assertRaisesRegex(RuntimeError, "empty"):
                backtest.fetch_kraken_ohlc("BTCUSD", 60)

    def test_fetch_invalid_input_never_touches_network(self):
        with mock.patch("urllib.request.urlopen", side_effect=AssertionError("network used")):
            with self.assertRaises(ValueError):
                backtest.fetch_kraken_ohlc("BTCUSD", interval=7)
            with self.assertRaises(ValueError):
                backtest.fetch_kraken_ohlc("BAD PAIR!", interval=60)

    def test_csv_loader_sorted_deduped_optional_volume(self):
        p = self.path("c.csv", "timestamp,open,high,low,close\n"
                      f"{T0 + 7200},3,4,2,3\n{T0},1,2,1,1\n{T0 + 3600},2,3,1,2\n{T0},5,6,4,5\n")
        cs = backtest.load_candles_from_file(p)
        self.assertEqual([c.ts for c in cs], [T0, T0 + 3600, T0 + 7200])
        self.assertEqual(cs[0].open, 5.0)
        self.assertEqual(cs[0].volume, 0.0)

    def test_csv_loader_iso_timestamps_volume_and_millis(self):
        p = self.path("c.csv", "Timestamp,Open,High,Low,Close,Volume\n"
                      "2024-01-01T00:00:00Z,1,2,1,1.5,7\n2024-01-01 01:00:00,1.5,2,1,1.8,8\n")
        cs = backtest.load_candles_from_file(p)
        self.assertEqual(cs[0].ts, 1704067200)
        self.assertEqual(cs[1].ts - cs[0].ts, 3600)
        self.assertEqual(cs[1].volume, 8.0)
        p2 = self.path("ms.csv", f"time,open,high,low,close\n{T0 * 1000},1,2,1,1\n")
        self.assertEqual(backtest.load_candles_from_file(p2)[0].ts, T0)

    def test_json_loader_list_of_dicts(self):
        data = [{"timestamp": T0 + 3600, "open": 2, "high": 3, "low": 1, "close": 2, "volume": 4},
                {"time": T0, "o": 1, "h": 2, "l": 1, "c": 1}]
        cs = backtest.load_candles_from_file(self.path("c.json", json.dumps(data)))
        self.assertEqual([c.ts for c in cs], [T0, T0 + 3600])
        self.assertEqual(cs[1].volume, 4.0)

    def test_json_loader_kraken_arrays_and_response(self):
        rows = [krow(T0 + 3600, 2, 3, 1, 2, "9"), krow(T0, 1, 2, 1, 1)]
        cs = backtest.load_candles_from_file(self.path("k.json", json.dumps(rows)))
        self.assertEqual([c.ts for c in cs], [T0, T0 + 3600])
        self.assertEqual(cs[1].volume, 9.0)
        cs = backtest.load_candles_from_file(self.path("r.json", json.dumps(kraken_payload(rows))))
        self.assertEqual(len(cs), 2)
        short = [[T0, 1, 2, 1, 1], [T0 + 3600, 1, 2, 1, 2, 5]]
        cs = backtest.load_candles_from_file(self.path("s.json", json.dumps(short)))
        self.assertEqual((cs[0].volume, cs[1].volume), (0.0, 5.0))

    def test_sniffs_json_without_extension(self):
        p = self.path("candles.dat", json.dumps([[T0, 1, 2, 1, 1]]))
        self.assertEqual(len(backtest.load_candles_from_file(p)), 1)

    def test_loader_rejects_bad_input(self):
        bad = {
            "empty.csv": "",
            "header_only.csv": "timestamp,open,high,low,close\n",
            "missing_col.csv": "timestamp,open,high,close\n1,1,2,1\n",
            "low_gt_high.csv": "timestamp,open,high,low,close\n1,1,1,2,1\n",
            "nan.csv": "timestamp,open,high,low,close\n1,nan,2,1,1\n",
            "inf.csv": "timestamp,open,high,low,close\n1,1,inf,1,1\n",
            "zero_price.csv": "timestamp,open,high,low,close\n1,0,2,0,1\n",
            "text.csv": "timestamp,open,high,low,close\n1,abc,2,1,1\n",
            "bad_ts.csv": "timestamp,open,high,low,close\nsoon,1,2,1,1\n",
            "neg_vol.csv": "timestamp,open,high,low,close,volume\n1,1,2,1,1,-5\n",
            "obj.json": json.dumps({"a": 1}),
            "badlen.json": json.dumps([[1, 2, 3]]),
        }
        for name, text in bad.items():
            with self.subTest(name=name), self.assertRaises(ValueError):
                backtest.load_candles_from_file(self.path(name, text))
        with self.assertRaises(OSError):
            backtest.load_candles_from_file(os.path.join(self.tmp.name, "nope.csv"))

    def test_clean_candles_sorts_and_dedupes(self):
        a, b, c = (backtest.Candle(t, 1, 1, 1, 1) for t in (30, 10, 20))
        dup = backtest.Candle(10, 2, 2, 2, 2)
        out = backtest.clean_candles([a, b, c, dup])
        self.assertEqual([x.ts for x in out], [10, 20, 30])
        self.assertEqual(out[0].open, 2)


class TestLookAhead(unittest.TestCase):
    def test_fill_is_next_bar_open_with_adverse_slippage(self):
        cs = make_candles(wave(30))
        res = run(cs, Scripted({3: Signal(BUY, 5_000.0), 8: Signal(SELL)}), slippage_bps=5.0)
        buy, sell = res.trades
        self.assertEqual((buy["side"], buy["signal_ts"], buy["ts"]), (BUY, cs[3].ts, cs[4].ts))
        self.assertAlmostEqual(buy["fill_price"], cs[4].open * 1.0005, places=9)
        self.assertNotAlmostEqual(buy["fill_price"], cs[3].close * 1.0005, places=6)
        self.assertEqual(buy["bar_open"], cs[4].open)
        self.assertEqual((sell["signal_ts"], sell["ts"]), (cs[8].ts, cs[9].ts))
        self.assertAlmostEqual(sell["fill_price"], cs[9].open * (1 - 0.0005), places=9)

    def test_future_bars_cannot_change_signal_or_fill(self):
        base = make_candles(wave(80))
        t = 30
        runs = []
        rng = random.Random(7)
        for _ in range(4):
            mutated = list(base)
            for j in range(t + 2, len(base)):  # rewrite everything after bar t+1
                p = rng.uniform(20, 400)
                mutated[j] = backtest.Candle(base[j].ts, p, p * 1.01, p * 0.99, p * rng.uniform(0.9, 1.1), 1.0)
            res = run(mutated, Scripted({t: Signal(BUY, 10_000.0)}), slippage_bps=5.0)
            runs.append(res.trades[0])
        for tr in runs:
            self.assertEqual(tr, runs[0])
            self.assertEqual(tr["ts"], base[t + 1].ts)
            self.assertAlmostEqual(tr["fill_price"], base[t + 1].open * 1.0005, places=9)

    def test_builtin_strategies_signals_ignore_future(self):
        cs = make_candles(wave(200))
        for name in backtest.STRATEGY_NAMES:
            full = backtest.make_strategy(name, {"rsi_period": 5, "ema_fast": 5, "ema_slow": 12})
            sigs_full = [full.update(c) for c in cs]
            for cut in (40, 77, 123, 199):
                part = backtest.make_strategy(name, {"rsi_period": 5, "ema_fast": 5, "ema_slow": 12})
                sigs = [part.update(c) for c in cs[:cut]]
                self.assertEqual(sigs, sigs_full[:cut], f"{name} cut={cut}")

    def test_prefix_invariance_of_full_engine(self):
        cs = make_candles(wave(240))
        params = {"ema_fast": 5, "ema_slow": 12, "rsi_period": 5, "dca_every": 10}
        for name in backtest.STRATEGY_NAMES:
            full = backtest.run_backtest(cs, name, params=params).trades
            for cut in range(2, len(cs) + 1, 11):
                part = backtest.run_backtest(cs[:cut], name, params=params).trades
                expect = [t for t in full if t["ts"] <= cs[cut - 1].ts]
                self.assertEqual(part, expect, f"{name} cut={cut}")

    def test_last_bar_signal_is_discarded(self):
        cs = make_candles(wave(10))
        res = run(cs, Scripted({9: Signal(BUY, 5_000.0)}))
        self.assertEqual(res.trades, [])


class TestAccounting(unittest.TestCase):
    def test_equity_equals_cash_plus_realized_plus_unrealized(self):
        rng = random.Random(11)
        series = {"wave": wave(300), "walk": []}
        p = 100.0
        for _ in range(300):
            p *= math.exp(rng.gauss(0, 0.02))
            series["walk"].append(p)
        for label, closes in series.items():
            cs = make_candles(closes)
            for name in backtest.STRATEGY_NAMES:
                for pct in (25.0, 100.0):
                    r = backtest.run_backtest(cs, name, max_position_pct=pct, max_drawdown_pct=None,
                                              params={"ema_fast": 5, "ema_slow": 12, "rsi_period": 5, "dca_every": 7})
                    self.assertLess(abs(r.final_equity - (r.starting_cash + r.realized_pnl + r.unrealized_pnl)), 1e-6,
                                    f"{label}/{name}/{pct}")
                    self.assertAlmostEqual(r.total_return_pct, (r.final_equity / r.starting_cash - 1) * 100, places=9)
                    self.assertGreaterEqual(r.position_qty, 0.0)

    def test_round_trips_actually_happen_in_invariant_runs(self):
        r = backtest.run_backtest(make_candles(wave(300)), "ema-cross", params={"ema_fast": 5, "ema_slow": 12})
        self.assertGreater(r.closed_trades, 0)
        self.assertAlmostEqual(r.realized_pnl, sum(t["realized_pnl"] for t in r.trades), places=6)

    def test_no_leverage_cash_never_negative_and_no_short(self):
        cs = make_candles(wave(120))
        # try to overspend: huge DCA buys, plus sells while flat
        plan = lambda i: Signal(BUY, 1e9) if i % 3 == 0 else Signal(SELL) if i % 3 == 2 else None
        r = run(cs, Scripted(plan), max_position_pct=100.0)
        self.assertGreaterEqual(r.final_equity - r.position_qty * cs[-1].close, -1e-9)  # cash >= 0
        for t in r.trades:
            self.assertGreater(t["qty"], 0)
        r2 = run(cs, Scripted({5: Signal(SELL)}))
        self.assertEqual(r2.trades, [])  # nothing to sell: no naked short

    def test_max_position_pct_caps_exposure(self):
        cs = flat(40)
        r = run(cs, Scripted(lambda i: Signal(BUY, 10_000.0)), fee_bps=0, slippage_bps=0, max_position_pct=25.0)
        self.assertAlmostEqual(sum(t["notional_usd"] for t in r.trades), 25_000.0, places=6)
        r = run(cs, Scripted(lambda i: Signal(BUY, None)), fee_bps=0, slippage_bps=0, max_position_pct=100.0)
        self.assertAlmostEqual(r.position_qty * 100.0, 100_000.0, places=6)

    def test_fee_and_slippage_drag(self):
        cs = flat(20)
        plan = {2: Signal(BUY, 20_000.0), 6: Signal(SELL)}
        free = run(cs, Scripted(plan), fee_bps=0, slippage_bps=0)
        costly = run(cs, Scripted(dict(plan)), fee_bps=10, slippage_bps=5)
        self.assertAlmostEqual(free.final_equity, 100_000.0, places=6)
        self.assertEqual((free.total_fees_usd, free.total_slippage_usd, free.total_cost_drag_usd), (0.0, 0.0, 0.0))
        self.assertLess(costly.total_return_pct, free.total_return_pct)
        self.assertGreater(costly.total_fees_usd, 0)
        self.assertGreater(costly.total_slippage_usd, 0)
        self.assertAlmostEqual(costly.total_cost_drag_usd, costly.total_fees_usd + costly.total_slippage_usd, places=9)
        # on flat prices the whole equity loss is exactly the explicit costs
        self.assertAlmostEqual(100_000.0 - costly.final_equity, costly.total_cost_drag_usd, places=6)
        self.assertAlmostEqual(costly.trades[0]["fee_usd"], 20.0, places=9)  # 10 bps of 20k
        self.assertAlmostEqual(costly.trades[0]["slippage_usd"], 20_000 - 20_000 / 1.0005, places=6)

    def test_cost_drag_on_real_strategies(self):
        cs = make_candles(wave(240))
        p = {"ema_fast": 5, "ema_slow": 12}
        free = backtest.run_backtest(cs, "ema-cross", fee_bps=0, slippage_bps=0, params=p, max_drawdown_pct=None)
        costly = backtest.run_backtest(cs, "ema-cross", fee_bps=10, slippage_bps=5, params=p, max_drawdown_pct=None)
        self.assertGreater(free.total_trades, 2)
        self.assertLess(costly.total_return_pct, free.total_return_pct)
        self.assertGreater(costly.total_cost_drag_usd, 0)


class TestCircuitBreaker(unittest.TestCase):
    CRASH = [100.0] * 12 + [95.0, 85.0, 75.0, 68.0, 62.0, 60.0] + [60.0] * 20

    def test_crash_triggers_halt_and_blocks_later_buys(self):
        cs = make_candles(self.CRASH, opens=[self.CRASH[max(i - 1, 0)] for i in range(len(self.CRASH))])
        plan = lambda i: Signal(BUY, 5_000.0) if i != 24 else Signal(SELL)
        r = backtest.run_backtest(cs, Scripted(plan), fee_bps=0, slippage_bps=0, max_position_pct=100.0, max_drawdown_pct=15.0)
        self.assertTrue(r.circuit_breaker_triggered)
        curve = dict(r.equity_curve)
        hwm = max(v for ts, v in r.equity_curve if ts <= r.circuit_breaker_ts)
        self.assertGreaterEqual((hwm - curve[r.circuit_breaker_ts]) / hwm * 100, 15.0 - 1e-9)
        peak = 100_000.0
        for ts, v in r.equity_curve:  # the breaker fires on the first bar whose drawdown reaches the limit
            peak = max(peak, v)
            if ts < r.circuit_breaker_ts:
                self.assertLess((peak - v) / peak * 100, 15.0)
        self.assertGreater(r.circuit_breaker_ts, cs[12].ts)
        buys = [t for t in r.trades if t["side"] == BUY]
        self.assertTrue(buys)
        self.assertTrue(all(t["ts"] <= r.circuit_breaker_ts for t in buys))
        self.assertGreater(r.buys_blocked_by_breaker, 0)
        sells = [t for t in r.trades if t["side"] == SELL]
        self.assertEqual(len(sells), 1)  # a risk-reducing sell is still allowed after the halt
        self.assertGreater(sells[0]["ts"], r.circuit_breaker_ts)
        self.assertEqual(r.position_qty, 0.0)

    def test_without_breaker_buying_continues(self):
        cs = make_candles(self.CRASH, opens=[self.CRASH[max(i - 1, 0)] for i in range(len(self.CRASH))])
        r = backtest.run_backtest(cs, Scripted(lambda i: Signal(BUY, 5_000.0)), fee_bps=0, slippage_bps=0,
                                  max_position_pct=100.0, max_drawdown_pct=None)
        self.assertFalse(r.circuit_breaker_triggered)
        self.assertIsNone(r.circuit_breaker_ts)
        self.assertEqual(r.buys_blocked_by_breaker, 0)
        self.assertTrue(any(t["ts"] > cs[18].ts for t in r.trades))

    def test_small_position_does_not_trip_breaker(self):
        cs = make_candles(self.CRASH, opens=[self.CRASH[max(i - 1, 0)] for i in range(len(self.CRASH))])
        r = backtest.run_backtest(cs, Scripted({1: Signal(BUY, None)}), fee_bps=0, slippage_bps=0,
                                  max_position_pct=25.0, max_drawdown_pct=15.0)
        self.assertFalse(r.circuit_breaker_triggered)  # 25% of a 40% crash is a 10% drawdown
        self.assertAlmostEqual(r.max_drawdown_pct, 10.0, delta=0.01)

    def test_default_breaker_is_15_pct_and_validated(self):
        self.assertEqual(backtest.BacktestConfig().max_drawdown_pct, 15.0)
        for bad in (0, -1, 101, float("nan")):
            with self.assertRaises(ValueError):
                run(flat(5), "dca", max_drawdown_pct=bad)


class TestStrategies(unittest.TestCase):
    def test_ema_cross_signals(self):
        closes = [100 - i for i in range(30)] + [70 + 2 * i for i in range(40)] + [150 - 3 * i for i in range(40)]
        s = backtest.EmaCross(5, 12)
        sigs = [(i, s.update(c)) for i, c in enumerate(make_candles(closes))]
        acts = [(i, x.action) for i, x in sigs if x]
        self.assertGreater(len(acts), 1)
        self.assertGreater(acts[0][0], 12)  # no signals during warm-up
        self.assertEqual(acts[0][1], BUY)
        self.assertGreaterEqual(acts[0][0], 30)
        self.assertEqual(acts[1][1], SELL)
        self.assertGreaterEqual(acts[1][0], 70)

    def test_ema_cross_exact_cross_detection(self):
        s = backtest.EmaCross(1, 3)
        closes = [10, 10, 10, 10, 12, 12]
        out = [s.update(c) for c in make_candles(closes, opens=closes)]
        self.assertEqual([o.action if o else None for o in out], [None, None, None, None, BUY, None])

    def test_ema_defaults_and_validation(self):
        s = backtest.make_strategy("ema-cross")
        self.assertEqual((s.fast, s.slow), (12, 26))
        for fast, slow in ((26, 12), (5, 5), (0, 5)):
            with self.assertRaises(ValueError):
                backtest.EmaCross(fast, slow)

    def test_ema_cross_engine_buys_to_cap_and_sells_full_position(self):
        cs = make_candles([100 - i for i in range(30)] + [70 + 2 * i for i in range(40)] + [150 - 3 * i for i in range(40)])
        r = backtest.run_backtest(cs, "ema-cross", params={"ema_fast": 5, "ema_slow": 12}, max_drawdown_pct=None,
                                  fee_bps=0, slippage_bps=0)
        self.assertEqual([t["side"] for t in r.trades][:2], [BUY, SELL])
        self.assertAlmostEqual(r.trades[0]["notional_usd"], 25_000.0, places=6)  # 25% of equity at entry
        self.assertAlmostEqual(r.trades[1]["qty"], r.trades[0]["qty"], places=12)

    def test_rsi_wilder_values(self):
        s = backtest.RsiReversion(2)
        for c in (10, 11, 10):
            s.update(backtest.Candle(0, c, c, c, c))
        self.assertAlmostEqual(s.rsi, 50.0, places=9)
        s.update(backtest.Candle(0, 12, 12, 12, 12))  # avg gain (0.5 + 2) / 2, avg loss 0.5 / 2
        self.assertAlmostEqual(s.rsi, 100 - 100 / (1 + 1.25 / 0.25), places=9)

    def test_rsi_extremes_and_flat(self):
        up = backtest.RsiReversion(3)
        for c in (1, 2, 3, 4, 5):
            up.update(backtest.Candle(0, c, c, c, c))
        self.assertEqual(up.rsi, 100.0)
        flat_s = backtest.RsiReversion(3)
        for _ in range(10):
            self.assertIsNone(flat_s.update(backtest.Candle(0, 7, 7, 7, 7)))
        self.assertEqual(flat_s.rsi, 50.0)

    def test_rsi_reversion_buys_oversold_sells_overbought(self):
        closes = [100, 101] * 8 + [98, 95, 91, 86, 80, 74] + [80, 88, 96, 104, 112, 120, 125]
        cs = make_candles(closes)
        s = backtest.RsiReversion(5)
        acts = [x.action for x in (s.update(c) for c in cs) if x]
        self.assertEqual(acts[:2], [BUY, SELL])
        r = backtest.run_backtest(cs, "rsi-reversion", params={"rsi_period": 5}, max_drawdown_pct=None)
        self.assertEqual([t["side"] for t in r.trades][:2], [BUY, SELL])
        self.assertGreater(r.trades[1]["ts"], r.trades[0]["ts"])

    def test_rsi_validation(self):
        for args in ((1,), (14, 70, 30), (14, -5, 70), (14, 30, 101)):
            with self.assertRaises(ValueError):
                backtest.RsiReversion(*args)

    def test_dca_buys_every_n_bars_fixed_dollar(self):
        r = run(flat(100), "dca", fee_bps=0, slippage_bps=0, params={"dca_every": 24, "dca_usd": 1000.0})
        self.assertEqual(len(r.trades), 5)
        self.assertTrue(all(t["notional_usd"] == 1000.0 and t["side"] == BUY for t in r.trades))
        cs = flat(100)
        self.assertEqual([t["signal_ts"] for t in r.trades], [cs[i].ts for i in (0, 24, 48, 72, 96)])
        self.assertAlmostEqual(r.position_qty, 50.0, places=9)

    def test_dca_defaults(self):
        s = backtest.make_strategy("dca", starting_cash=50_000.0)
        self.assertEqual((s.every, s.usd), (24, 500.0))

    def test_dca_respects_position_cap_cash_and_breaker(self):
        r = run(flat(100), "dca", fee_bps=0, slippage_bps=0, max_position_pct=25.0,
                params={"dca_every": 1, "dca_usd": 10_000.0})
        self.assertEqual([t["notional_usd"] for t in r.trades], [10_000.0, 10_000.0, 5_000.0])
        r = run(flat(40), "dca", fee_bps=10, slippage_bps=0, starting_cash=3_000.0, max_position_pct=100.0,
                params={"dca_every": 1, "dca_usd": 1_000.0})
        self.assertEqual(len(r.trades), 3)
        self.assertAlmostEqual(r.trades[2]["notional_usd"], 998.0 / 1.001, places=6)
        self.assertLess(abs(r.final_equity - (3_000.0 - r.total_cost_drag_usd)), 1e-6)
        crash = [100.0] * 5 + [50.0] * 40
        cs = make_candles(crash, opens=crash)
        r = backtest.run_backtest(cs, "dca", fee_bps=0, slippage_bps=0, max_position_pct=100.0, max_drawdown_pct=10.0,
                                  params={"dca_every": 1, "dca_usd": 20_000.0})
        self.assertTrue(r.circuit_breaker_triggered)
        self.assertTrue(all(t["ts"] <= r.circuit_breaker_ts for t in r.trades))

    def test_dca_validation(self):
        for args in ((0, 100.0), (24, 0.0), (24, -1.0)):
            with self.assertRaises(ValueError):
                backtest.Dca(*args)

    def test_make_strategy_unknown(self):
        with self.assertRaises(ValueError):
            backtest.make_strategy("moon-shot")
        with self.assertRaises(ValueError):
            backtest.make_strategy("dca", {"bogus": 1})


class TestBenchmarkAndCompare(unittest.TestCase):
    def test_buy_and_hold_matched_and_full_exact(self):
        closes = [100 + i for i in range(50)]
        cs = make_candles(closes)
        cfg = backtest.BacktestConfig(max_position_pct=25.0)
        full = backtest.buy_and_hold(cs, cfg, 100.0)
        n = 100_000.0 / 1.001
        expect = n / (cs[1].open * 1.0005) * cs[-1].close
        self.assertAlmostEqual(full.final_equity, expect, places=6)
        matched = backtest.buy_and_hold(cs, cfg)
        n25 = 25_000.0
        expect25 = 100_000.0 - n25 * 1.001 + n25 / (cs[1].open * 1.0005) * cs[-1].close
        self.assertAlmostEqual(matched.final_equity, expect25, places=6)
        zero = backtest.BacktestConfig(fee_bps=0, slippage_bps=0)
        m0 = backtest.buy_and_hold(cs, zero)
        self.assertAlmostEqual(m0.return_pct, 0.25 * (cs[-1].close / cs[1].open - 1) * 100, places=9)
        self.assertGreater(full.return_pct, matched.return_pct)

    def test_benchmark_starts_on_first_tradable_bar_open(self):
        cs = make_candles([100] * 10 + [200], opens=[50] + [100] * 10)
        bh = backtest.buy_and_hold(cs, backtest.BacktestConfig(fee_bps=0, slippage_bps=0), 100.0)
        self.assertAlmostEqual(bh.final_equity, 100_000.0 * 2.0, places=6)  # bar 0 open (50) is never used

    def test_result_reports_matched_and_full_benchmarks_and_alpha(self):
        cs = make_candles(wave(200))
        r = backtest.run_backtest(cs, "ema-cross", params={"ema_fast": 5, "ema_slow": 12})
        cfg = backtest.BacktestConfig()
        self.assertAlmostEqual(r.buy_and_hold_return_pct, backtest.buy_and_hold(cs, cfg).return_pct, places=12)
        self.assertAlmostEqual(r.buy_and_hold_full_return_pct, backtest.buy_and_hold(cs, cfg, 100.0).return_pct, places=12)
        self.assertAlmostEqual(r.alpha_vs_bh_pct, r.total_return_pct - r.buy_and_hold_return_pct, places=12)
        for key in ("total_return_pct", "buy_and_hold_return_pct", "buy_and_hold_full_return_pct", "alpha_vs_bh_pct",
                    "max_drawdown_pct", "sharpe_ratio", "sortino_ratio", "total_trades", "closed_trades", "win_rate_pct",
                    "profit_factor", "total_fees_usd", "total_slippage_usd", "total_cost_drag_usd",
                    "circuit_breaker_triggered", "bars_evaluated", "start_ts", "end_ts"):
            self.assertIn(key, r.to_dict())
        self.assertEqual((r.bars_evaluated, r.start_ts, r.end_ts), (200, cs[0].ts, cs[-1].ts))

    def test_compare_strategies_ranks_with_benchmarks(self):
        cs = make_candles(wave(240))
        comp = backtest.compare_strategies(cs, interval=60, pair="BTCUSD", params={"ema_fast": 5, "ema_slow": 12, "rsi_period": 5})
        self.assertEqual([r.strategy for r in comp.results], ["ema-cross", "rsi-reversion", "dca"])
        names = [row["name"] for row in comp.ranking]
        self.assertEqual(len(names), 5)
        self.assertIn("buy-and-hold (25%)", names)
        self.assertIn("buy-and-hold (100%)", names)
        rets = [row["return_pct"] for row in comp.ranking]
        self.assertEqual(rets, sorted(rets, reverse=True))
        self.assertEqual([row["rank"] for row in comp.ranking], [1, 2, 3, 4, 5])
        d = strict_loads(json.dumps(comp.to_dict(), allow_nan=False))
        self.assertEqual(d["pair"], "BTCUSD")
        self.assertEqual(len(d["benchmarks"]), 2)
        self.assertNotIn("equity_curve", d["results"][0])

    def test_benchmark_trade_count_reflects_actual_fills(self):
        # Regression (PR #7 / 2674a71): a matched 1% allocation of $10 is a $0.10 order (< MIN_ORDER_USD) -> 0 fills.
        cs = make_candles(wave(120))
        cfg = backtest.BacktestConfig(starting_cash=10.0, max_position_pct=1.0)
        self.assertEqual(backtest.buy_and_hold(cs, cfg).trades, 0)
        self.assertEqual(backtest.buy_and_hold(cs, cfg, 100.0).trades, 1)
        comp = backtest.compare_strategies(cs, interval=60, starting_cash=10.0, max_position_pct=1.0,
                                           params={"ema_fast": 5, "ema_slow": 12, "rsi_period": 5})
        rows = {row["name"]: row for row in comp.ranking}
        self.assertEqual(rows["buy-and-hold (1%)"]["trades"], 0)
        self.assertEqual(rows["buy-and-hold (100%)"]["trades"], 1)


class TestMetrics(unittest.TestCase):
    CURVE = [(i, v) for i, v in enumerate([100.0, 102.0, 101.0, 104.0, 103.0, 107.0, 105.0])]

    def expected(self, interval):
        rets = [b[1] / a[1] - 1 for a, b in zip(self.CURVE, self.CURVE[1:])]
        ann = math.sqrt(525_600 / interval)
        sharpe = statistics.mean(rets) / statistics.stdev(rets) * ann
        dd = math.sqrt(sum(min(r, 0) ** 2 for r in rets) / len(rets))
        return sharpe, statistics.mean(rets) / dd * ann

    def test_sharpe_sortino_match_reference_and_annualize_from_interval(self):
        for interval in (60, 1440):
            sh, so = backtest._return_stats(self.CURVE, interval)
            esh, eso = self.expected(interval)
            self.assertAlmostEqual(sh, esh, places=9)
            self.assertAlmostEqual(so, eso, places=9)
        s60 = backtest._return_stats(self.CURVE, 60)[0]
        s1440 = backtest._return_stats(self.CURVE, 1440)[0]
        self.assertAlmostEqual(s60 / s1440, math.sqrt(24), places=9)

    def test_degenerate_returns_are_zero(self):
        self.assertEqual(backtest._return_stats([(0, 100.0)], 60), (0.0, 0.0))
        self.assertEqual(backtest._return_stats([(0, 100.0), (1, 101.0)], 60), (0.0, 0.0))
        self.assertEqual(backtest._return_stats([(i, 100.0) for i in range(10)], 60), (0.0, 0.0))
        self.assertEqual(backtest._return_stats([(i, 100.0 * 1.01 ** i) for i in range(10)], 60)[1], 0.0)  # no downside

    def test_win_rate_and_profit_factor(self):
        opens = [100.0] * 20
        opens[4], opens[7], opens[10], opens[13] = 100.0, 110.0, 110.0, 100.0
        cs = make_candles(opens, opens=opens)
        plan = {3: Signal(BUY, None), 6: Signal(SELL), 9: Signal(BUY, None), 12: Signal(SELL)}
        r = run(cs, Scripted(plan), fee_bps=10, slippage_bps=5, max_position_pct=25.0)
        pnls = [t["realized_pnl"] for t in r.trades if t["side"] == SELL]
        self.assertEqual(len(pnls), 2)
        self.assertGreater(pnls[0], 0)
        self.assertLess(pnls[1], 0)
        self.assertEqual((r.total_trades, r.closed_trades, r.win_rate_pct), (4, 2, 50.0))
        self.assertAlmostEqual(r.profit_factor, pnls[0] / -pnls[1], places=9)

    def test_profit_factor_none_without_losses_and_json_is_valid(self):
        opens = [100.0] * 8 + [120.0] * 12
        cs = make_candles(opens, opens=opens)
        r = run(cs, Scripted({3: Signal(BUY, None), 9: Signal(SELL)}))
        self.assertEqual((r.closed_trades, r.win_rate_pct), (1, 100.0))
        self.assertIsNone(r.profit_factor)
        strict_loads(json.dumps(r.to_dict(), allow_nan=False))
        r = run(cs, Scripted({}))
        self.assertEqual((r.closed_trades, r.total_trades), (0, 0))
        self.assertIsNone(r.win_rate_pct)
        self.assertIsNone(r.profit_factor)

    def test_max_drawdown_from_high_water_mark(self):
        closes = [100.0] * 5 + [120.0] * 5 + [90.0] * 5
        cs = make_candles(closes, opens=closes)
        r = run(cs, Scripted({1: Signal(BUY, None)}), fee_bps=0, slippage_bps=0, max_position_pct=100.0)
        self.assertAlmostEqual(r.max_drawdown_pct, 25.0, places=6)  # 120 -> 90


class TestEdgeCases(unittest.TestCase):
    def test_flat_prices_zero_variance_ratios(self):
        cs = flat(120)
        for name in backtest.STRATEGY_NAMES:
            r = backtest.run_backtest(cs, name, fee_bps=0, slippage_bps=0, max_drawdown_pct=None)
            self.assertEqual((r.sharpe_ratio, r.sortino_ratio), (0.0, 0.0), name)
            self.assertEqual(r.total_return_pct, 0.0)
            self.assertEqual(r.max_drawdown_pct, 0.0)
            strict_loads(json.dumps(r.to_dict(), allow_nan=False))
        bh = backtest.buy_and_hold(cs, backtest.BacktestConfig(fee_bps=0, slippage_bps=0))
        self.assertEqual((bh.sharpe_ratio, bh.sortino_ratio), (0.0, 0.0))

    def test_flat_prices_with_costs_stay_finite(self):
        comp = backtest.compare_strategies(flat(120), pair="X")
        text = json.dumps(comp.to_dict(), allow_nan=False)
        strict_loads(text)

    def test_empty_and_too_short_series(self):
        for cs in ([], [flat(1)[0]]):
            with self.assertRaisesRegex(ValueError, "at least 2 candles"):
                backtest.run_backtest(cs, "ema-cross")
            with self.assertRaises(ValueError):
                backtest.compare_strategies(cs)
            with self.assertRaises(ValueError):
                backtest.buy_and_hold(cs)
        two = backtest.run_backtest(flat(2), "dca")
        self.assertEqual(two.bars_evaluated, 2)
        self.assertEqual(len(two.trades), 1)  # signal on bar 0 close, fill at bar 1 open
        short = backtest.run_backtest(make_candles(wave(10)), "ema-cross")
        self.assertEqual(short.total_trades, 0)  # shorter than the slow-EMA warm-up: no signals, no crash

    def test_unsorted_and_duplicate_timestamps_are_normalised(self):
        cs = make_candles(wave(120))
        shuffled = list(cs)
        random.Random(3).shuffle(shuffled)
        shuffled += [cs[10], cs[50]]
        a = backtest.run_backtest(cs, "dca", params={"dca_every": 5}).to_dict()
        b = backtest.run_backtest(shuffled, "dca", params={"dca_every": 5}).to_dict()
        self.assertEqual(a, b)
        self.assertEqual(b["bars_evaluated"], 120)

    def test_invalid_parameters(self):
        cs = flat(10)
        bad = [dict(interval=7), dict(interval=0), dict(starting_cash=0), dict(starting_cash=-5),
               dict(starting_cash=float("nan")), dict(fee_bps=-1), dict(fee_bps=10_000), dict(slippage_bps=-0.1),
               dict(slippage_bps=float("inf")), dict(max_position_pct=0), dict(max_position_pct=100.1),
               dict(max_position_pct=-1)]
        for kw in bad:
            with self.subTest(kw=kw), self.assertRaises(ValueError):
                backtest.run_backtest(cs, "dca", **kw)
        with self.assertRaises(ValueError):
            backtest.run_backtest(cs, "nope")
        with self.assertRaises(ValueError):
            backtest.compare_strategies(cs, interval=3)

    def test_all_valid_intervals_run(self):
        for iv in backtest.VALID_INTERVALS:
            r = backtest.run_backtest(make_candles(wave(40), step=iv * 60), "dca", interval=iv)
            self.assertEqual(r.interval, iv)

    def test_extreme_prices_remain_finite(self):
        closes = [1e-8 * (1.5 ** (i % 30)) for i in range(200)]
        comp = backtest.compare_strategies(make_candles(closes), pair="MEME")
        strict_loads(json.dumps(comp.to_dict(), allow_nan=False))


class TestCli(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.csv = os.path.join(self.tmp.name, "btc.csv")
        with open(self.csv, "w", encoding="utf-8") as fh:
            fh.write("timestamp,open,high,low,close,volume\n")
            for c in make_candles(wave(240)):
                fh.write(f"{c.ts},{c.open},{c.high},{c.low},{c.close},{c.volume}\n")
        net = mock.patch("urllib.request.urlopen", side_effect=AssertionError("network must not be used"))
        net.start()
        self.addCleanup(net.stop)

    def call(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = guard.main(["backtest", *argv])
        return rc, out.getvalue(), err.getvalue()

    def test_json_all_strategies_end_to_end(self):
        rc, out, err = self.call("--pair", "BTCUSD", "--file", self.csv, "--strategy", "all", "--json",
                                 "--ema-fast", "5", "--ema-slow", "12")
        self.assertEqual((rc, err), (0, ""))
        d = strict_loads(out)
        self.assertEqual(d["pair"], "BTCUSD")
        self.assertEqual(d["bars_evaluated"], 240)
        self.assertEqual(len(d["ranking"]), 5)
        self.assertEqual([r["strategy"] for r in d["results"]], ["ema-cross", "rsi-reversion", "dca"])
        self.assertEqual(json.dumps(d, allow_nan=False), json.dumps(strict_loads(out), allow_nan=False))

    def test_json_single_strategy_options_are_applied(self):
        rc, out, _ = self.call("--file", self.csv, "--strategy", "dca", "--json", "--cash", "50000", "--fee-bps", "0",
                               "--slippage-bps", "0", "--max-position-pct", "10", "--max-drawdown-pct", "0",
                               "--dca-every", "10", "--dca-usd", "500", "--interval", "60")
        self.assertEqual(rc, 0)
        d = strict_loads(out)
        self.assertEqual(d["strategy"], "dca")
        self.assertEqual(d["starting_cash"], 50_000.0)
        self.assertEqual(d["config"]["max_drawdown_pct"], None)
        self.assertEqual(d["config"]["max_position_pct"], 10.0)
        self.assertEqual(d["params"], {"dca_every": 10, "dca_usd": 500.0})
        self.assertEqual(d["total_fees_usd"], 0.0)
        self.assertTrue(all(t["notional_usd"] <= 500.0 + 1e-9 for t in d["trades"]))
        self.assertLessEqual(d["position_qty"] * d["trades"][-1]["bar_open"], 0.10 * d["final_equity"] * 1.5)
        self.assertLess(abs(d["final_equity"] - (d["starting_cash"] + d["realized_pnl"] + d["unrealized_pnl"])), 1e-6)

    def test_text_output(self):
        rc, out, _ = self.call("--file", self.csv, "--strategy", "ema-cross", "--ema-fast", "5", "--ema-slow", "12")
        self.assertEqual(rc, 0)
        for needle in ("BACKTEST", "ema-cross", "buy & hold", "Sharpe", "circuit breaker", "t+1 open"):
            self.assertIn(needle, out)
        rc, out, _ = self.call("--file", self.csv)
        self.assertIn("BACKTEST COMPARISON", out)
        self.assertIn("buy-and-hold (25%)", out)
        self.assertIn("buy-and-hold (100%)", out)

    def test_errors_exit_1_without_traceback(self):
        for argv in (("--file", self.csv, "--interval", "7"), ("--file", self.csv + ".missing"), ("--pair", "??", "--file", self.csv),
                     ("--file", self.csv, "--max-position-pct", "0"), ("--file", self.csv, "--fee-bps", "-1")):
            with self.subTest(argv=argv):
                rc, out, err = self.call(*argv)
                self.assertEqual(rc, 1)
                self.assertTrue(err.startswith("error:"))
                self.assertNotIn("Traceback", err)

    def test_live_path_uses_fetch_with_normalised_args(self):
        cs = make_candles(wave(100))
        with mock.patch("backtest.fetch_kraken_ohlc", return_value=cs) as f:
            rc, out, _ = self.call("--pair", "sol/usd", "--interval", "240", "--strategy", "dca", "--json", "--since", "5")
        self.assertEqual(rc, 0)
        f.assert_called_once_with("SOLUSD", interval=240, since=5)
        self.assertEqual(strict_loads(out)["pair"], "SOLUSD")

    def test_v11_and_v12_subcommands_still_registered(self):
        parser = guard.build_parser()
        choices = next(a for a in parser._actions if getattr(a, "choices", None)).choices
        for name in ("execution", "oracle", "check-7702", "check-permit", "scan-url", "scan-repo", "paper", "demo", "backtest"):
            self.assertIn(name, choices)

    def test_subprocess_cli_json(self):
        res = subprocess.run([sys.executable, os.path.join(ROOT, "guard.py"), "backtest", "--file", self.csv, "--json"],
                             capture_output=True, text=True, timeout=60)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(len(strict_loads(res.stdout)["ranking"]), 5)


class TestHygiene(unittest.TestCase):
    def test_backtest_module_has_no_static_scan_flags(self):
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(ROOT, "backtest.py"), encoding="utf-8") as src, \
                    open(os.path.join(tmp, "backtest.py"), "w", encoding="utf-8") as dst:
                dst.write(src.read())
            rep = security.scan_repo(tmp)
        self.assertEqual(rep.verdict, "PASS", [f.code for f in rep.findings])
        self.assertEqual([f for f in rep.findings if f.severity in ("WARN", "BLOCK")], [])

    def test_only_public_ohlc_get_endpoint(self):
        self.assertEqual(backtest.KRAKEN_OHLC_URL, "https://api.kraken.com/0/public/OHLC")
        with open(os.path.join(ROOT, "backtest.py"), encoding="utf-8") as fh:
            text = fh.read()
        self.assertNotIn("/private/", text)
        self.assertEqual(text.count("urlopen("), 1)


if __name__ == "__main__":
    unittest.main()
