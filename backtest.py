"""PTESG v1.3 - deterministic, look-ahead-free strategy backtester and benchmark engine.

Strictly read-only toward the outside world: the only network access is Kraken's public
GET /0/public/OHLC endpoint (no API credentials, no accounts, no order placement of any kind).
Backtests can also run 100% offline from a CSV / JSON file.

Execution model (zero look-ahead)
  * A strategy sees candles strictly one at a time, in order: after it has consumed bar t it may emit
    a signal. The signal is computed from candles [0..t] only and is executed at the OPEN of bar t+1,
    never at the close of bar t. The last bar's signal is discarded (there is no t+1).
  * Buys fill at open * (1 + slippage_bps/10000), sells at open * (1 - slippage_bps/10000); a taker
    fee of fee_bps is charged on the notional of every fill.
  * No leverage and no shorting: a buy can only spend available cash, a sell can only close what is held.
  * max_position_pct caps the position at that share of current equity (marked at the execution open).
  * Circuit breaker: equity is marked at every bar close. When drawdown from the high-water mark reaches
    max_drawdown_pct the breaker latches: new buys are refused for the rest of the run (sells still work).

Accounting (same convention as paper.py)
  * buy:  cash -= notional + fee; the entry fee is capitalised into the cost basis.
  * sell: cash += notional - fee; realized PnL = (notional - fee) - cost basis of the quantity sold.
  * final_equity == starting_cash + realized_pnl + unrealized_pnl (unrealized marked at the last close,
    ignoring the cost of liquidating).

Benchmarks use the identical window (first tradable bar open = bar 1 open, to the last close) and the
identical fee + slippage model: buy-and-hold with max_position_pct of starting cash (matched allocation)
and buy-and-hold with 100% deployed.
"""
from __future__ import annotations

import csv
import json
import math
import re
import time
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone

KRAKEN_OHLC_URL = "https://api.kraken.com/0/public/OHLC"
USER_AGENT = "pretrade-guard/1.3 (read-only research)"
VALID_INTERVALS = (1, 5, 15, 30, 60, 240, 1440, 10080, 21600)
STRATEGY_NAMES = ("ema-cross", "rsi-reversion", "dca")
MINUTES_PER_YEAR = 525_600  # crypto trades 24/7, 365 days

DEFAULT_START_CASH = 100_000.0
DEFAULT_FEE_BPS = 10.0
DEFAULT_SLIPPAGE_BPS = 5.0
DEFAULT_MAX_POSITION_PCT = 25.0
DEFAULT_MAX_DRAWDOWN_PCT = 15.0
DEFAULT_DCA_PCT_OF_CASH = 1.0   # default DCA purchase = 1% of starting cash
MIN_ORDER_USD = 1.0             # smaller orders are skipped
BUY, SELL = "buy", "sell"

_PAIR_RE = re.compile(r"^[A-Z0-9]{3,20}$")


# ------------------------------------------------------------------------------ data model
@dataclass(frozen=True)
class Candle:
    ts: int          # bar open time, unix seconds (UTC)
    open: float
    high: float
    low: float
    close: float
    volume: float = 0.0


def _finite(x, default=0.0):
    return float(x) if isinstance(x, (int, float)) and math.isfinite(x) else default


def _num(value, name: str) -> float:
    if isinstance(value, bool):
        raise ValueError(f"{name}: not a number: {value!r}")
    try:
        f = float(value)
    except (TypeError, ValueError):
        raise ValueError(f"{name}: not a number: {value!r}") from None
    if not math.isfinite(f):
        raise ValueError(f"{name}: not finite: {value!r}")
    return f


def validate_interval(interval) -> int:
    if isinstance(interval, bool) or not isinstance(interval, int) or interval not in VALID_INTERVALS:
        raise ValueError(f"invalid interval {interval!r}; valid: {', '.join(str(i) for i in VALID_INTERVALS)}")
    return interval


def normalize_pair(pair: str) -> str:
    """'btc/usd', 'BTC-USD', 'sol_usd' -> 'BTCUSD'."""
    if not isinstance(pair, str):
        raise ValueError("pair must be a string")
    p = re.sub(r"[\s/_\-]", "", pair).upper()
    if not _PAIR_RE.match(p):
        raise ValueError(f"invalid pair {pair!r}")
    return p


def _parse_ts(value) -> int:
    if isinstance(value, bool):
        raise ValueError(f"timestamp: invalid value {value!r}")
    if isinstance(value, str):
        s = value.strip()
        try:
            f = float(s)
        except ValueError:
            try:
                dt = datetime.fromisoformat(s.replace("Z", "+00:00").replace("z", "+00:00"))
            except ValueError:
                raise ValueError(f"timestamp: unrecognised value {value!r}") from None
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return int(dt.timestamp())
    else:
        f = value
    f = _num(f, "timestamp")
    if f > 1e11:  # epoch milliseconds
        f /= 1000.0
    if f < 0:
        raise ValueError(f"timestamp: negative value {value!r}")
    return int(f)


def make_candle(ts, o, h, l, c, v=0.0) -> Candle:
    """Validate and build a Candle (finite, positive prices, low <= high, non-negative volume)."""
    candle = Candle(_parse_ts(ts), _num(o, "open"), _num(h, "high"), _num(l, "low"), _num(c, "close"),
                    _num(v, "volume"))
    if min(candle.open, candle.high, candle.low, candle.close) <= 0:
        raise ValueError(f"candle {candle.ts}: prices must be positive")
    if candle.low > candle.high:
        raise ValueError(f"candle {candle.ts}: low {candle.low} > high {candle.high}")
    if candle.volume < 0:
        raise ValueError(f"candle {candle.ts}: negative volume")
    return candle


def clean_candles(candles) -> list[Candle]:
    """Sort ascending by timestamp and drop duplicate timestamps (the last occurrence wins)."""
    by_ts: dict[int, Candle] = {}
    for c in candles:
        by_ts[c.ts] = c
    return [by_ts[t] for t in sorted(by_ts)]


# ------------------------------------------------------------------------------ data loaders
def _kraken_row(row) -> Candle:
    # Kraken: [time, open, high, low, close, vwap, volume, count]; short form: [ts, o, h, l, c(, volume)]
    if not isinstance(row, (list, tuple)):
        raise ValueError(f"candle row must be an array, got {type(row).__name__}")
    n = len(row)
    if n >= 8:
        return make_candle(row[0], row[1], row[2], row[3], row[4], row[6])
    if n in (5, 6):
        return make_candle(*row)
    raise ValueError(f"unsupported candle array of length {n} (expected 5, 6 or >=8 elements)")


def parse_kraken_ohlc(payload: dict, interval: int, drop_incomplete: bool = True,
                      now: float | None = None) -> list[Candle]:
    """Parse a Kraken OHLC response body. The last row is the still-forming bar; it is dropped by default
    because its high/low/close are not final yet (using it would leak the future into the past)."""
    if not isinstance(payload, dict):
        raise RuntimeError("Kraken returned a non-object response")
    if payload.get("error"):
        raise RuntimeError(f"Kraken API error: {payload['error']}")
    result = payload.get("result") or {}
    key = next((k for k in result if k != "last"), None)
    if key is None:
        raise RuntimeError("Kraken returned empty result")
    candles = clean_candles(_kraken_row(r) for r in result[key])
    if drop_incomplete and candles:
        t = time.time() if now is None else now
        if candles[-1].ts + interval * 60 > t:
            candles = candles[:-1]
    return candles


def fetch_kraken_ohlc(pair: str, interval: int = 60, since: int | None = None, timeout: float = 10.0,
                      drop_incomplete: bool = True) -> list[Candle]:
    """Fetch public OHLC candles (GET only). Sorted ascending, deduplicated by timestamp."""
    interval = validate_interval(interval)
    params = {"pair": normalize_pair(pair), "interval": interval}
    if since is not None:
        params["since"] = int(since)
    req = urllib.request.Request(f"{KRAKEN_OHLC_URL}?{urllib.parse.urlencode(params)}",
                                 headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        payload = json.loads(resp.read().decode("utf-8"))
    return parse_kraken_ohlc(payload, interval, drop_incomplete=drop_incomplete)


_FIELD_ALIASES = {
    "ts": ("timestamp", "time", "ts", "date", "datetime"),
    "o": ("open", "o"), "h": ("high", "h"), "l": ("low", "l"), "c": ("close", "c"),
    "v": ("volume", "vol", "v"),
}


def _row_from_mapping(m: dict) -> Candle:
    low = {str(k).strip().lower(): v for k, v in m.items()}

    def pick(field_key: str, required: bool = True):
        for alias in _FIELD_ALIASES[field_key]:
            if alias in low and low[alias] not in (None, ""):
                return low[alias]
        if required:
            raise ValueError(f"missing column/field '{_FIELD_ALIASES[field_key][0]}'")
        return 0.0

    return make_candle(pick("ts"), pick("o"), pick("h"), pick("l"), pick("c"), pick("v", required=False))


def load_candles_from_file(path: str) -> list[Candle]:
    """Load candles from CSV (timestamp,open,high,low,close[,volume]) or JSON (list of objects, list of
    Kraken-style arrays, or a raw Kraken OHLC response). Sorted ascending and deduplicated."""
    with open(path, "r", encoding="utf-8-sig", newline="") as fh:
        text = fh.read()
    stripped = text.lstrip()
    if not stripped:
        raise ValueError(f"{path}: file is empty")
    is_json = path.lower().endswith(".json") or (not path.lower().endswith(".csv") and stripped[0] in "[{")
    rows: list[Candle] = []
    if is_json:
        data = json.loads(text)
        if isinstance(data, dict) and isinstance(data.get("result"), dict):
            result = data["result"]
            key = next((k for k in result if k != "last"), None)
            data = result[key] if key is not None else []
        if not isinstance(data, list):
            raise ValueError(f"{path}: JSON must be a list of candles")
        for i, item in enumerate(data):
            try:
                rows.append(_row_from_mapping(item) if isinstance(item, dict) else _kraken_row(item))
            except ValueError as e:
                raise ValueError(f"{path}: candle #{i}: {e}") from None
    else:
        reader = csv.DictReader(text.splitlines())
        for i, rec in enumerate(reader):
            try:
                rows.append(_row_from_mapping(rec))
            except ValueError as e:
                raise ValueError(f"{path}: row {i + 2}: {e}") from None
    if not rows:
        raise ValueError(f"{path}: no candles found")
    return clean_candles(rows)


# ------------------------------------------------------------------------------ strategies
@dataclass
class Signal:
    action: str                 # "buy" | "sell" (sell always closes the whole position)
    usd: float | None = None    # buy notional; None = fill up to max_position_pct
    reason: str = ""


class Strategy:
    """Consumes candles one at a time, so it can never see the future."""
    name = "strategy"

    def update(self, candle: Candle) -> Signal | None:
        raise NotImplementedError

    def params(self) -> dict:
        return {}


class EmaCross(Strategy):
    name = "ema-cross"

    def __init__(self, fast: int = 12, slow: int = 26):
        if fast < 1 or slow < 2 or fast >= slow:
            raise ValueError("ema-cross needs 1 <= ema_fast < ema_slow")
        self.fast, self.slow = int(fast), int(slow)
        self._af, self._as = 2.0 / (self.fast + 1), 2.0 / (self.slow + 1)
        self._ef = self._es = None
        self._prev_diff = 0.0
        self._seen = 0

    def update(self, candle: Candle) -> Signal | None:
        x = candle.close
        if self._ef is None:
            self._ef = self._es = x
        else:
            self._ef += self._af * (x - self._ef)
            self._es += self._as * (x - self._es)
        diff = self._ef - self._es
        prev, self._prev_diff = self._prev_diff, diff
        self._seen += 1
        if self._seen <= self.slow:  # warm-up
            return None
        if prev <= 0.0 < diff:
            return Signal(BUY, None, f"EMA{self.fast} crossed above EMA{self.slow}")
        if prev >= 0.0 > diff:
            return Signal(SELL, None, f"EMA{self.fast} crossed below EMA{self.slow}")
        return None

    def params(self) -> dict:
        return {"ema_fast": self.fast, "ema_slow": self.slow}


class RsiReversion(Strategy):
    name = "rsi-reversion"

    def __init__(self, period: int = 14, oversold: float = 30.0, overbought: float = 70.0):
        if period < 2 or not 0 <= oversold < overbought <= 100:
            raise ValueError("rsi-reversion needs period >= 2 and 0 <= oversold < overbought <= 100")
        self.period, self.oversold, self.overbought = int(period), float(oversold), float(overbought)
        self.rsi: float | None = None
        self._prev_close = None
        self._n = 0
        self._sum_g = self._sum_l = 0.0
        self._avg_g = self._avg_l = 0.0

    def update(self, candle: Candle) -> Signal | None:
        close = candle.close
        if self._prev_close is None:
            self._prev_close = close
            return None
        change = close - self._prev_close
        self._prev_close = close
        gain, loss = max(change, 0.0), max(-change, 0.0)
        self._n += 1
        if self._n <= self.period:  # Wilder seed: simple average of the first N price changes
            self._sum_g += gain
            self._sum_l += loss
            if self._n < self.period:
                return None
            self._avg_g, self._avg_l = self._sum_g / self.period, self._sum_l / self.period
        else:
            self._avg_g = (self._avg_g * (self.period - 1) + gain) / self.period
            self._avg_l = (self._avg_l * (self.period - 1) + loss) / self.period
        prev, self.rsi = self.rsi, self._compute()
        if prev is None:
            return None
        if prev >= self.oversold > self.rsi:
            return Signal(BUY, None, f"RSI{self.period} fell below {self.oversold:g} ({self.rsi:.1f})")
        if prev <= self.overbought < self.rsi:
            return Signal(SELL, None, f"RSI{self.period} rose above {self.overbought:g} ({self.rsi:.1f})")
        return None

    def _compute(self) -> float:
        if self._avg_l == 0.0:
            return 100.0 if self._avg_g > 0.0 else 50.0
        return 100.0 - 100.0 / (1.0 + self._avg_g / self._avg_l)

    def params(self) -> dict:
        return {"rsi_period": self.period, "oversold": self.oversold, "overbought": self.overbought}


class Dca(Strategy):
    name = "dca"

    def __init__(self, every: int = 24, usd: float = 1_000.0):
        if int(every) < 1 or not usd > 0 or not math.isfinite(usd):
            raise ValueError("dca needs dca_every >= 1 and dca_usd > 0")
        self.every, self.usd = int(every), float(usd)
        self._i = 0

    def update(self, candle: Candle) -> Signal | None:
        due = self._i % self.every == 0
        self._i += 1
        return Signal(BUY, self.usd, f"DCA every {self.every} bars") if due else None

    def params(self) -> dict:
        return {"dca_every": self.every, "dca_usd": self.usd}


class _BuyHold(Strategy):
    name = "buy-and-hold"

    def __init__(self):
        self._done = False

    def update(self, candle: Candle) -> Signal | None:
        if self._done:
            return None
        self._done = True
        return Signal(BUY, None, "buy and hold")


_PARAM_KEYS = {"ema_fast", "ema_slow", "rsi_period", "oversold", "overbought", "dca_every", "dca_usd"}


def make_strategy(name: str, params: dict | None = None, starting_cash: float = DEFAULT_START_CASH) -> Strategy:
    params = dict(params or {})
    unknown = set(params) - _PARAM_KEYS
    if unknown:
        raise ValueError(f"unknown strategy parameter(s): {', '.join(sorted(unknown))}")

    def get(key, default):
        v = params.get(key)
        return default if v is None else v

    if name == "ema-cross":
        return EmaCross(get("ema_fast", 12), get("ema_slow", 26))
    if name == "rsi-reversion":
        return RsiReversion(get("rsi_period", 14), get("oversold", 30.0), get("overbought", 70.0))
    if name == "dca":
        return Dca(get("dca_every", 24), get("dca_usd", starting_cash * DEFAULT_DCA_PCT_OF_CASH / 100.0))
    raise ValueError(f"unknown strategy {name!r}; choose from {', '.join(STRATEGY_NAMES)}")


# ------------------------------------------------------------------------------ engine
@dataclass
class BacktestConfig:
    interval: int = 60
    starting_cash: float = DEFAULT_START_CASH
    fee_bps: float = DEFAULT_FEE_BPS
    slippage_bps: float = DEFAULT_SLIPPAGE_BPS
    max_position_pct: float = DEFAULT_MAX_POSITION_PCT
    max_drawdown_pct: float | None = DEFAULT_MAX_DRAWDOWN_PCT   # None disables the circuit breaker

    def validate(self) -> "BacktestConfig":
        validate_interval(self.interval)
        if not (math.isfinite(self.starting_cash) and self.starting_cash > 0):
            raise ValueError("starting_cash must be positive")
        if not (math.isfinite(self.fee_bps) and 0 <= self.fee_bps < 10_000):
            raise ValueError("fee_bps must be in [0, 10000)")
        if not (math.isfinite(self.slippage_bps) and 0 <= self.slippage_bps < 10_000):
            raise ValueError("slippage_bps must be in [0, 10000)")
        if not (math.isfinite(self.max_position_pct) and 0 < self.max_position_pct <= 100):
            raise ValueError("max_position_pct must be in (0, 100]")
        if self.max_drawdown_pct is not None and not (math.isfinite(self.max_drawdown_pct)
                                                      and 0 < self.max_drawdown_pct <= 100):
            raise ValueError("max_drawdown_pct must be in (0, 100] (or None to disable)")
        return self


@dataclass
class Trade:
    side: str
    signal_ts: int        # bar t whose close produced the signal
    ts: int               # bar t+1 whose open was the execution price reference
    bar_open: float
    fill_price: float
    qty: float
    notional_usd: float
    fee_usd: float
    slippage_usd: float
    realized_pnl: float   # 0.0 for buys
    reason: str = ""


@dataclass
class _Sim:
    cash: float
    qty: float
    cost: float
    realized: float
    fees: float
    slippage: float
    trades: list
    curve: list
    max_dd: float
    breaker: bool
    breaker_ts: int | None
    blocked_buys: int


def _simulate(candles: list[Candle], strat: Strategy, cfg: BacktestConfig) -> _Sim:
    fee_rate, slip = cfg.fee_bps / 10_000.0, cfg.slippage_bps / 10_000.0
    s = _Sim(cfg.starting_cash, 0.0, 0.0, 0.0, 0.0, 0.0, [], [], 0.0, False, None, 0)
    hwm = cfg.starting_cash
    pending: tuple[Signal, int] | None = None
    last = len(candles) - 1
    for i, c in enumerate(candles):
        if pending is not None:
            sig, sig_ts = pending
            pending = None
            if sig.action == BUY:
                if s.breaker:
                    s.blocked_buys += 1
                else:
                    fill = c.open * (1.0 + slip)
                    held_value = s.qty * c.open
                    room = cfg.max_position_pct / 100.0 * (s.cash + held_value) - held_value
                    want = room if sig.usd is None else min(sig.usd, room)
                    notional = min(want, s.cash / (1.0 + fee_rate))
                    if notional >= MIN_ORDER_USD:
                        fee = notional * fee_rate
                        qty = notional / fill
                        s.cash = max(0.0, s.cash - notional - fee)
                        s.qty += qty
                        s.cost += notional + fee
                        s.fees += fee
                        slip_usd = notional - qty * c.open
                        s.slippage += slip_usd
                        s.trades.append(Trade(BUY, sig_ts, c.ts, c.open, fill, qty, notional, fee, slip_usd, 0.0,
                                              sig.reason))
            elif sig.action == SELL and s.qty > 0.0:
                fill = c.open * (1.0 - slip)
                qty = s.qty
                notional = qty * fill
                fee = notional * fee_rate
                pnl = notional - fee - s.cost
                slip_usd = qty * c.open - notional
                s.cash += notional - fee
                s.realized += pnl
                s.fees += fee
                s.slippage += slip_usd
                s.trades.append(Trade(SELL, sig_ts, c.ts, c.open, fill, qty, notional, fee, slip_usd, pnl, sig.reason))
                s.qty = 0.0
                s.cost = 0.0
        equity = s.cash + s.qty * c.close
        s.curve.append((c.ts, equity))
        hwm = max(hwm, equity)
        dd = (hwm - equity) / hwm * 100.0
        s.max_dd = max(s.max_dd, dd)
        if cfg.max_drawdown_pct is not None and not s.breaker and dd >= cfg.max_drawdown_pct - 1e-12:
            s.breaker, s.breaker_ts = True, c.ts
        signal = strat.update(c)
        if signal is not None and i < last:
            pending = (signal, c.ts)
    return s


def _return_stats(curve: list, interval: int) -> tuple[float, float]:
    """(annualized Sharpe, annualized Sortino) from per-bar equity returns; 0.0 when undefined."""
    rets = [b[1] / a[1] - 1.0 for a, b in zip(curve, curve[1:]) if a[1] > 0]
    if len(rets) < 2:
        return 0.0, 0.0
    ann = math.sqrt(MINUTES_PER_YEAR / interval)
    mean = sum(rets) / len(rets)
    std = math.sqrt(sum((r - mean) ** 2 for r in rets) / (len(rets) - 1))
    downside = math.sqrt(sum(min(r, 0.0) ** 2 for r in rets) / len(rets))
    sharpe = mean / std * ann if std > 1e-12 else 0.0
    sortino = mean / downside * ann if downside > 1e-12 else 0.0
    return _finite(sharpe), _finite(sortino)


@dataclass
class BenchmarkResult:
    label: str
    allocation_pct: float
    return_pct: float
    final_equity: float
    max_drawdown_pct: float
    sharpe_ratio: float
    sortino_ratio: float
    total_cost_drag_usd: float
    trades: int = 0

    def to_dict(self) -> dict:
        return _sanitize(asdict(self))


def _check_candles(candles) -> list[Candle]:
    cs = clean_candles(candles)
    if len(cs) < 2:
        raise ValueError(f"need at least 2 candles to backtest (signal on bar t, fill on bar t+1); got {len(cs)}")
    return cs


def buy_and_hold(candles, config: BacktestConfig | None = None, allocation_pct: float | None = None) -> BenchmarkResult:
    """Buy at the open of the first tradable bar (bar 1) and hold to the last close, same costs as strategies.
    allocation_pct defaults to config.max_position_pct (matched allocation); use 100 for full deployment."""
    cfg = config or BacktestConfig()
    pct = cfg.max_position_pct if allocation_pct is None else allocation_pct
    cfg = BacktestConfig(cfg.interval, cfg.starting_cash, cfg.fee_bps, cfg.slippage_bps, pct, None).validate()
    cs = _check_candles(candles)
    sim = _simulate(cs, _BuyHold(), cfg)
    final = sim.curve[-1][1]
    sharpe, sortino = _return_stats(sim.curve, cfg.interval)
    label = f"buy-and-hold ({pct:g}%)"
    return BenchmarkResult(label, pct, (final / cfg.starting_cash - 1.0) * 100.0, final, sim.max_dd, sharpe, sortino,
                           sim.fees + sim.slippage, len(sim.trades))


@dataclass
class BacktestResult:
    strategy: str
    pair: str
    interval: int
    params: dict
    config: dict
    total_return_pct: float
    buy_and_hold_return_pct: float          # matched allocation (max_position_pct of starting cash)
    buy_and_hold_full_return_pct: float     # 100% deployed
    alpha_vs_bh_pct: float                  # total_return_pct - buy_and_hold_return_pct
    max_drawdown_pct: float
    sharpe_ratio: float
    sortino_ratio: float
    total_trades: int
    closed_trades: int
    win_rate_pct: float | None              # None when nothing was closed
    profit_factor: float | None             # None when there is no losing closed trade
    total_fees_usd: float
    total_slippage_usd: float
    total_cost_drag_usd: float
    circuit_breaker_triggered: bool
    circuit_breaker_ts: int | None
    buys_blocked_by_breaker: int
    bars_evaluated: int
    start_ts: int
    end_ts: int
    starting_cash: float
    final_equity: float
    realized_pnl: float
    unrealized_pnl: float
    position_qty: float
    trades: list = field(default_factory=list)
    equity_curve: list = field(default_factory=list, repr=False)

    def to_dict(self) -> dict:
        d = asdict(self)
        d.pop("equity_curve", None)
        return _sanitize(d)


def _sanitize(obj):
    """Make the structure strict-JSON safe: NaN/Inf become None."""
    if isinstance(obj, float):
        return obj if math.isfinite(obj) else None
    if isinstance(obj, dict):
        return {k: _sanitize(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_sanitize(v) for v in obj]
    return obj


def run_backtest(candles, strategy="ema-cross", interval: int = 60, starting_cash: float = DEFAULT_START_CASH,
                 fee_bps: float = DEFAULT_FEE_BPS, slippage_bps: float = DEFAULT_SLIPPAGE_BPS,
                 max_position_pct: float = DEFAULT_MAX_POSITION_PCT,
                 max_drawdown_pct: float | None = DEFAULT_MAX_DRAWDOWN_PCT,
                 params: dict | None = None, pair: str = "?") -> BacktestResult:
    """Run one strategy (a name or a Strategy instance) over the candles and benchmark it."""
    cfg = BacktestConfig(interval, float(starting_cash), float(fee_bps), float(slippage_bps),
                         float(max_position_pct), max_drawdown_pct).validate()
    strat = make_strategy(strategy, params, cfg.starting_cash) if isinstance(strategy, str) else strategy
    cs = _check_candles(candles)
    sim = _simulate(cs, strat, cfg)

    final = sim.curve[-1][1]
    mark = cs[-1].close
    unrealized = sim.qty * mark - sim.cost
    sells = [t for t in sim.trades if t.side == SELL]
    wins = [t.realized_pnl for t in sells if t.realized_pnl > 0]
    losses = [-t.realized_pnl for t in sells if t.realized_pnl < 0]
    pf = (sum(wins) / sum(losses)) if losses and sum(losses) > 0 else None
    sharpe, sortino = _return_stats(sim.curve, cfg.interval)
    bh = buy_and_hold(cs, cfg)
    bh_full = buy_and_hold(cs, cfg, 100.0)
    total_ret = (final / cfg.starting_cash - 1.0) * 100.0
    return BacktestResult(
        strategy=getattr(strat, "name", "custom"), pair=pair, interval=cfg.interval, params=strat.params(),
        config=asdict(cfg), total_return_pct=total_ret, buy_and_hold_return_pct=bh.return_pct,
        buy_and_hold_full_return_pct=bh_full.return_pct, alpha_vs_bh_pct=total_ret - bh.return_pct,
        max_drawdown_pct=sim.max_dd, sharpe_ratio=sharpe, sortino_ratio=sortino,
        total_trades=len(sim.trades), closed_trades=len(sells),
        win_rate_pct=(len(wins) / len(sells) * 100.0) if sells else None,
        profit_factor=_finite(pf, None) if pf is not None else None,
        total_fees_usd=sim.fees, total_slippage_usd=sim.slippage, total_cost_drag_usd=sim.fees + sim.slippage,
        circuit_breaker_triggered=sim.breaker, circuit_breaker_ts=sim.breaker_ts,
        buys_blocked_by_breaker=sim.blocked_buys, bars_evaluated=len(cs), start_ts=cs[0].ts, end_ts=cs[-1].ts,
        starting_cash=cfg.starting_cash, final_equity=final, realized_pnl=sim.realized, unrealized_pnl=unrealized,
        position_qty=sim.qty, trades=[asdict(t) for t in sim.trades], equity_curve=list(sim.curve),
    )


@dataclass
class Comparison:
    pair: str
    interval: int
    bars_evaluated: int
    start_ts: int
    end_ts: int
    benchmarks: list
    results: list
    ranking: list

    def to_dict(self) -> dict:
        return _sanitize({
            "pair": self.pair, "interval": self.interval, "bars_evaluated": self.bars_evaluated,
            "start_ts": self.start_ts, "end_ts": self.end_ts,
            "benchmarks": [b.to_dict() for b in self.benchmarks],
            "results": [r.to_dict() for r in self.results],
            "ranking": self.ranking,
        })


def compare_strategies(candles, interval: int = 60, starting_cash: float = DEFAULT_START_CASH,
                       fee_bps: float = DEFAULT_FEE_BPS, slippage_bps: float = DEFAULT_SLIPPAGE_BPS,
                       max_position_pct: float = DEFAULT_MAX_POSITION_PCT,
                       max_drawdown_pct: float | None = DEFAULT_MAX_DRAWDOWN_PCT,
                       params: dict | None = None, pair: str = "?") -> Comparison:
    """Run ema-cross, rsi-reversion and dca over the same candles and rank them with both buy-and-hold rows."""
    cfg = BacktestConfig(interval, float(starting_cash), float(fee_bps), float(slippage_bps),
                         float(max_position_pct), max_drawdown_pct).validate()
    cs = _check_candles(candles)
    results = [run_backtest(cs, name, interval=cfg.interval, starting_cash=cfg.starting_cash, fee_bps=cfg.fee_bps,
                            slippage_bps=cfg.slippage_bps, max_position_pct=cfg.max_position_pct,
                            max_drawdown_pct=cfg.max_drawdown_pct, params=params, pair=pair)
               for name in STRATEGY_NAMES]
    benchmarks = [buy_and_hold(cs, cfg), buy_and_hold(cs, cfg, 100.0)]
    rows = [{"name": r.strategy, "kind": "strategy", "return_pct": r.total_return_pct,
             "alpha_vs_bh_pct": r.alpha_vs_bh_pct, "max_drawdown_pct": r.max_drawdown_pct,
             "sharpe_ratio": r.sharpe_ratio, "trades": r.total_trades} for r in results]
    rows += [{"name": b.label, "kind": "benchmark", "return_pct": b.return_pct, "alpha_vs_bh_pct": None,
              "max_drawdown_pct": b.max_drawdown_pct, "sharpe_ratio": b.sharpe_ratio, "trades": b.trades} for b in benchmarks]
    rows.sort(key=lambda r: (-r["return_pct"], r["name"]))
    for rank, row in enumerate(rows, 1):
        row["rank"] = rank
    return Comparison(pair, cfg.interval, len(cs), cs[0].ts, cs[-1].ts, benchmarks, results, rows)
