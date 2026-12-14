"""Read-only pre-trade execution check (PTESG v1.4): Kraken public order book + optional Chainlink oracle.

Combines execution.audit_book (live public Depth) with oracle.check_feed (public eth_call reads).
No accounts, no API credentials, no orders. Shared by guard.py and the public scanner_web.py layer,
which deliberately never imports the private paper-trading or backtesting modules.
"""
from __future__ import annotations

import math
import re

import execution
import oracle
from execution import BLOCK, PASS, WARN, worst

PAIR_RE = re.compile(r"^[A-Za-z0-9]{2,12}(?:/[A-Za-z0-9]{2,8})?$")
MAX_USD = 10_000_000.0


def validate_pretrade(pair, side, usd, feed=None) -> tuple[str, str, float, str | None]:
    if not isinstance(pair, str) or not PAIR_RE.fullmatch(pair.strip()):
        raise ValueError("pair must look like ETHUSD or ETH/USD (letters/digits only)")
    if not isinstance(side, str) or side.strip().lower() not in ("buy", "sell"):
        raise ValueError("side must be 'buy' or 'sell'")
    if isinstance(usd, bool) or not isinstance(usd, (int, float)):
        raise ValueError("usd must be a number")
    usd = float(usd)
    if not math.isfinite(usd) or usd <= 0 or usd > MAX_USD:
        raise ValueError(f"usd must be > 0 and <= {MAX_USD:,.0f}")
    if feed in (None, ""):
        feed = None
    else:
        if not isinstance(feed, str):
            raise ValueError("feed must be a string such as ETH/USD")
        feed, _ = oracle.resolve_feed(feed)  # ValueError for unknown feeds (built-in allowlist only)
    return pair.strip().upper().replace("/", ""), side.strip().lower(), usd, feed


def evaluate_pretrade(pair: str, side: str, usd: float, feed: str | None = None,
                      thresholds: execution.Thresholds | None = None,
                      fetch_depth=None, check_feed=None) -> dict:
    """Run the read-only execution audit and, if a feed is given, a Chainlink sanity check using the
    order-book mid as spot. Returns a JSON-safe dict with an overall verdict (worst of both)."""
    pair, side, usd, feed = validate_pretrade(pair, side, usd, feed)
    fetch_depth = fetch_depth or execution.fetch_kraken_depth
    check_feed = check_feed or oracle.check_feed
    bids, asks, key = fetch_depth(pair)
    ex = execution.audit_book(bids, asks, side, usd, pair=key, thresholds=thresholds)
    verdict = ex.verdict
    reasons = [f"execution: {r}" for r in ex.reasons]
    orc = None
    if feed is not None:
        o = check_feed(feed, spot=ex.mid)
        orc = o.to_dict()
        verdict = worst(verdict, o.verdict)
        reasons += [f"oracle: {r}" for r in o.reasons]
    return {"check": "pretrade", "verdict": verdict, "pair": key, "side": side, "usd": usd, "feed": feed,
            "execution": ex.to_dict(), "oracle": orc, "reasons": reasons}


__all__ = ["evaluate_pretrade", "validate_pretrade", "PASS", "WARN", "BLOCK"]
