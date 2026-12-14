"""Live public order-book execution auditor (read-only).

Uses Kraken's public REST Depth endpoint. No API keys, no orders, no wallets.
Pure math lives in ``audit_book`` so it can be unit-tested deterministically.
"""
from __future__ import annotations

import json
import urllib.parse
import urllib.request
from dataclasses import dataclass, asdict, field
from typing import Iterable, Sequence

KRAKEN_DEPTH_URL = "https://api.kraken.com/0/public/Depth"
USER_AGENT = "pretrade-guard/1.0 (read-only research)"

PASS, WARN, BLOCK = "PASS", "WARN", "BLOCK"
_RANK = {PASS: 0, WARN: 1, BLOCK: 2}


def worst(*verdicts: str) -> str:
    return max(verdicts, key=lambda v: _RANK[v]) if verdicts else PASS


@dataclass
class Thresholds:
    warn_spread_bps: float = 10.0
    block_spread_bps: float = 50.0
    warn_slippage_bps: float = 15.0
    block_slippage_bps: float = 75.0
    # Minimum depth (USD) on the consumed side as a multiple of order size; below -> WARN.
    min_depth_multiple: float = 3.0


@dataclass
class ExecutionReport:
    pair: str
    side: str
    usd_size: float
    best_bid: float
    best_ask: float
    mid: float
    spread_bps: float
    vwap: float | None
    slippage_bps: float | None
    filled_usd: float
    fill_ratio: float
    levels_consumed: int
    depth_usd_side: float
    depth_usd_bids: float
    depth_usd_asks: float
    verdict: str
    reasons: list = field(default_factory=list)
    source: str = "kraken-public-depth"

    def to_dict(self) -> dict:
        return asdict(self)


def _norm_levels(levels: Iterable[Sequence]) -> list[tuple[float, float]]:
    out = []
    for lv in levels:
        price, vol = float(lv[0]), float(lv[1])
        if price > 0 and vol > 0:
            out.append((price, vol))
    return out


def fetch_kraken_depth(pair: str, count: int = 500, timeout: float = 15.0) -> tuple[list, list, str]:
    """Fetch public order book. Returns (bids, asks, resolved_pair_key)."""
    qs = urllib.parse.urlencode({"pair": pair.upper().replace("/", ""), "count": int(count)})
    req = urllib.request.Request(f"{KRAKEN_DEPTH_URL}?{qs}", headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    if data.get("error"):
        raise RuntimeError(f"Kraken API error: {data['error']}")
    result = data.get("result") or {}
    if not result:
        raise RuntimeError("Kraken returned empty result")
    key = next(iter(result))
    book = result[key]
    return book.get("bids", []), book.get("asks", []), key


def walk_book(levels: Sequence[tuple[float, float]], usd_size: float) -> tuple[float, float, float, int]:
    """Spend/receive ``usd_size`` USD against price levels.

    Returns (base_qty_filled, usd_filled, vwap, levels_consumed).
    """
    remaining = usd_size
    base = 0.0
    usd = 0.0
    consumed = 0
    for price, vol in levels:
        if remaining <= 1e-12:
            break
        level_usd = price * vol
        take_usd = min(level_usd, remaining)
        base += take_usd / price
        usd += take_usd
        remaining -= take_usd
        consumed += 1
    vwap = (usd / base) if base > 0 else float("nan")
    return base, usd, vwap, consumed


def audit_book(bids, asks, side: str, usd_size: float, pair: str = "?",
               thresholds: Thresholds | None = None) -> ExecutionReport:
    th = thresholds or Thresholds()
    side = side.lower()
    if side not in ("buy", "sell"):
        raise ValueError("side must be 'buy' or 'sell'")
    if usd_size <= 0:
        raise ValueError("usd_size must be positive")

    bids_n = sorted(_norm_levels(bids), key=lambda x: -x[0])
    asks_n = sorted(_norm_levels(asks), key=lambda x: x[0])
    if not bids_n or not asks_n:
        raise ValueError("order book missing bids or asks")

    best_bid, best_ask = bids_n[0][0], asks_n[0][0]
    reasons: list[str] = []
    verdict = PASS
    if best_bid >= best_ask:
        reasons.append(f"crossed/locked book: best bid {best_bid} >= best ask {best_ask}")
        verdict = BLOCK

    mid = (best_bid + best_ask) / 2.0
    spread_bps = (best_ask - best_bid) / mid * 10_000

    consumed_side = asks_n if side == "buy" else bids_n
    base, usd_filled, vwap, consumed = walk_book(consumed_side, usd_size)
    fill_ratio = usd_filled / usd_size

    slippage_bps: float | None
    if base > 0:
        # Cost of execution versus the mid: positive = worse than mid.
        slippage_bps = ((vwap - mid) / mid * 10_000) if side == "buy" else ((mid - vwap) / mid * 10_000)
    else:
        slippage_bps = None

    depth_bids = sum(p * v for p, v in bids_n)
    depth_asks = sum(p * v for p, v in asks_n)
    depth_side = depth_asks if side == "buy" else depth_bids

    if spread_bps >= th.block_spread_bps:
        verdict = worst(verdict, BLOCK); reasons.append(f"spread {spread_bps:.2f} bps >= block {th.block_spread_bps} bps")
    elif spread_bps >= th.warn_spread_bps:
        verdict = worst(verdict, WARN); reasons.append(f"spread {spread_bps:.2f} bps >= warn {th.warn_spread_bps} bps")

    if fill_ratio < 0.999999:
        verdict = worst(verdict, BLOCK)
        reasons.append(f"insufficient visible depth: only {fill_ratio*100:.1f}% of ${usd_size:,.2f} fillable")
    elif slippage_bps is not None:
        if slippage_bps >= th.block_slippage_bps:
            verdict = worst(verdict, BLOCK); reasons.append(f"slippage {slippage_bps:.2f} bps >= block {th.block_slippage_bps} bps")
        elif slippage_bps >= th.warn_slippage_bps:
            verdict = worst(verdict, WARN); reasons.append(f"slippage {slippage_bps:.2f} bps >= warn {th.warn_slippage_bps} bps")

    if depth_side < usd_size * th.min_depth_multiple:
        verdict = worst(verdict, WARN)
        reasons.append(f"thin book: {side}-side depth ${depth_side:,.0f} < {th.min_depth_multiple}x order size")

    if not reasons:
        reasons.append("spread, slippage and depth within thresholds")

    return ExecutionReport(
        pair=pair, side=side, usd_size=usd_size,
        best_bid=best_bid, best_ask=best_ask, mid=mid, spread_bps=spread_bps,
        vwap=None if base == 0 else vwap, slippage_bps=slippage_bps,
        filled_usd=usd_filled, fill_ratio=fill_ratio, levels_consumed=consumed,
        depth_usd_side=depth_side, depth_usd_bids=depth_bids, depth_usd_asks=depth_asks,
        verdict=verdict, reasons=reasons,
    )


def audit_live(pair: str, side: str, usd_size: float, count: int = 500,
               thresholds: Thresholds | None = None) -> ExecutionReport:
    bids, asks, key = fetch_kraken_depth(pair, count=count)
    return audit_book(bids, asks, side, usd_size, pair=key, thresholds=thresholds)
