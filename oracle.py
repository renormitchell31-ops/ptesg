"""Live on-chain Chainlink price-feed freshness & sanity checker (read-only).

Uses public Ethereum JSON-RPC ``eth_call`` via stdlib urllib. Never signs or sends transactions.
"""
from __future__ import annotations

import json
import time
import urllib.request
from dataclasses import dataclass, asdict, field

from execution import PASS, WARN, BLOCK, worst

DEFAULT_RPC = "https://ethereum-rpc.publicnode.com"
USER_AGENT = "pretrade-guard/1.0 (read-only research)"

SEL_DECIMALS = "0x313ce567"
SEL_LATEST_ROUND_DATA = "0xfeaf968c"
SEL_DESCRIPTION = "0x7284e416"

FEEDS = {
    "ETH/USD": {"address": "0x5f4eC3Df9cbd43714FE2740f5E3616155c5b8419", "heartbeat": 3600, "kraken_pair": "ETHUSD"},
    "BTC/USD": {"address": "0xF4030086522a5bEEa4988F8cA5B36dbC97BeE88c", "heartbeat": 3600, "kraken_pair": "XBTUSD"},
}


@dataclass
class OracleThresholds:
    # Staleness relative to the feed heartbeat.
    warn_stale_ratio: float = 1.0    # age > 1.0x heartbeat -> WARN
    block_stale_ratio: float = 2.0   # age > 2.0x heartbeat -> BLOCK
    warn_divergence_bps: float = 50.0
    block_divergence_bps: float = 200.0
    max_future_skew_s: int = 60


@dataclass
class OracleReport:
    feed: str
    address: str
    decimals: int
    round_id: int
    answer_raw: int
    price: float
    started_at: int
    updated_at: int
    answered_in_round: int
    now: int
    staleness_s: int
    heartbeat_s: int
    spot: float | None
    divergence_bps: float | None
    verdict: str
    reasons: list = field(default_factory=list)
    description: str | None = None
    rpc: str = DEFAULT_RPC

    def to_dict(self) -> dict:
        return asdict(self)


def rpc_call(method: str, params: list, rpc: str = DEFAULT_RPC, timeout: float = 15.0):
    # Only these two READ-ONLY methods can ever be sent. Each branch builds its body with a literal method so the
    # request is provably read-only (the oracle can never send a state-changing JSON-RPC call).
    if method == "eth_call":
        payload = {"jsonrpc": "2.0", "id": 1, "method": "eth_call", "params": params}
    elif method == "eth_getBlockByNumber":
        payload = {"jsonrpc": "2.0", "id": 1, "method": "eth_getBlockByNumber", "params": params}
    else:
        raise ValueError(f"oracle only issues read-only RPC methods (eth_call, eth_getBlockByNumber), not {method!r}")
    body = json.dumps(payload).encode()
    req = urllib.request.Request(rpc, data=body, headers={"Content-Type": "application/json", "User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode())
    if "error" in data:
        raise RuntimeError(f"RPC error: {data['error']}")
    return data["result"]


def eth_call(to: str, data: str, rpc: str = DEFAULT_RPC, block: str = "latest") -> str:
    return rpc_call("eth_call", [{"to": to, "data": data}, block], rpc=rpc)


def _words(hexdata: str) -> list[int]:
    h = hexdata[2:] if hexdata.startswith("0x") else hexdata
    if len(h) % 64 != 0:
        raise ValueError(f"unexpected ABI payload length {len(h)}")
    return [int(h[i:i + 64], 16) for i in range(0, len(h), 64)]


def _to_signed(x: int, bits: int = 256) -> int:
    return x - (1 << bits) if x >= (1 << (bits - 1)) else x


def decode_uint(hexdata: str) -> int:
    w = _words(hexdata)
    if not w:
        raise ValueError("empty return data")
    return w[0]


def decode_latest_round_data(hexdata: str) -> dict:
    w = _words(hexdata)
    if len(w) < 5:
        raise ValueError(f"latestRoundData returned {len(w)} words, expected 5")
    return {
        "roundId": w[0],
        "answer": _to_signed(w[1]),
        "startedAt": w[2],
        "updatedAt": w[3],
        "answeredInRound": w[4],
    }


def decode_string(hexdata: str) -> str:
    h = hexdata[2:] if hexdata.startswith("0x") else hexdata
    b = bytes.fromhex(h)
    if len(b) < 64:
        return ""
    length = int.from_bytes(b[32:64], "big")
    return b[64:64 + length].decode("utf-8", errors="replace")


def resolve_feed(feed: str) -> tuple[str, dict]:
    key = feed.upper().replace("-", "/").replace("_", "/")
    if "/" not in key and key.endswith("USD"):
        key = key[:-3] + "/USD"
    if key not in FEEDS:
        raise ValueError(f"unknown feed {feed!r}; built-in feeds: {', '.join(FEEDS)}")
    return key, FEEDS[key]


def evaluate_round(feed: str, address: str, decimals: int, rnd: dict, heartbeat: int,
                   now: int | None = None, spot: float | None = None,
                   thresholds: OracleThresholds | None = None, description: str | None = None,
                   rpc: str = DEFAULT_RPC) -> OracleReport:
    th = thresholds or OracleThresholds()
    now = int(time.time()) if now is None else int(now)
    reasons: list[str] = []
    verdict = PASS

    answer = int(rnd["answer"])
    updated_at = int(rnd["updatedAt"])
    round_id = int(rnd["roundId"])
    answered_in_round = int(rnd["answeredInRound"])
    price = answer / (10 ** decimals)
    staleness = now - updated_at

    if answer <= 0:
        verdict = worst(verdict, BLOCK); reasons.append(f"non-positive oracle answer ({answer})")
    if updated_at == 0:
        verdict = worst(verdict, BLOCK); reasons.append("updatedAt is 0 (round never completed)")
    if answered_in_round < round_id:
        verdict = worst(verdict, BLOCK)
        reasons.append(f"answeredInRound {answered_in_round} < roundId {round_id} (stale carried-over answer)")
    if staleness < -th.max_future_skew_s:
        verdict = worst(verdict, BLOCK); reasons.append(f"updatedAt is {-staleness}s in the future (clock/feed anomaly)")

    if updated_at != 0:
        if staleness > heartbeat * th.block_stale_ratio:
            verdict = worst(verdict, BLOCK)
            reasons.append(f"stale: {staleness}s > {th.block_stale_ratio}x heartbeat ({heartbeat}s)")
        elif staleness > heartbeat * th.warn_stale_ratio:
            verdict = worst(verdict, WARN)
            reasons.append(f"aging: {staleness}s > {th.warn_stale_ratio}x heartbeat ({heartbeat}s)")

    divergence = None
    if spot is not None:
        if spot <= 0:
            verdict = worst(verdict, BLOCK); reasons.append(f"invalid spot price {spot}")
        elif price > 0:
            divergence = abs(spot - price) / price * 10_000
            if divergence >= th.block_divergence_bps:
                verdict = worst(verdict, BLOCK)
                reasons.append(f"spot/oracle divergence {divergence:.1f} bps >= block {th.block_divergence_bps} bps")
            elif divergence >= th.warn_divergence_bps:
                verdict = worst(verdict, WARN)
                reasons.append(f"spot/oracle divergence {divergence:.1f} bps >= warn {th.warn_divergence_bps} bps")

    if not reasons:
        reasons.append("answer positive, round complete, fresh within heartbeat"
                       + (", spot within divergence limits" if spot is not None else ""))

    return OracleReport(
        feed=feed, address=address, decimals=decimals, round_id=round_id, answer_raw=answer, price=price,
        started_at=int(rnd["startedAt"]), updated_at=updated_at, answered_in_round=answered_in_round,
        now=now, staleness_s=staleness, heartbeat_s=heartbeat, spot=spot, divergence_bps=divergence,
        verdict=verdict, reasons=reasons, description=description, rpc=rpc,
    )


def check_feed(feed: str, spot: float | None = None, rpc: str = DEFAULT_RPC,
               thresholds: OracleThresholds | None = None, now: int | None = None) -> OracleReport:
    key, meta = resolve_feed(feed)
    addr = meta["address"]
    decimals = decode_uint(eth_call(addr, SEL_DECIMALS, rpc=rpc))
    rnd = decode_latest_round_data(eth_call(addr, SEL_LATEST_ROUND_DATA, rpc=rpc))
    try:
        desc = decode_string(eth_call(addr, SEL_DESCRIPTION, rpc=rpc))
    except Exception:
        desc = None
    if now is None:
        # Use the chain's latest block timestamp as "now" when available (robust to local clock drift).
        try:
            blk = rpc_call("eth_getBlockByNumber", ["latest", False], rpc=rpc)
            now = int(blk["timestamp"], 16)
        except Exception:
            now = None
    return evaluate_round(key, addr, decimals, rnd, meta["heartbeat"], now=now, spot=spot,
                          thresholds=thresholds, description=desc, rpc=rpc)


def fetch_kraken_mid(pair: str, timeout: float = 15.0) -> float:
    """Live spot mid from Kraken public Ticker (read-only)."""
    url = "https://api.kraken.com/0/public/Ticker?pair=" + pair
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode())
    if data.get("error"):
        raise RuntimeError(f"Kraken API error: {data['error']}")
    t = next(iter(data["result"].values()))
    bid, ask = float(t["b"][0]), float(t["a"][0])
    return (bid + ask) / 2.0
