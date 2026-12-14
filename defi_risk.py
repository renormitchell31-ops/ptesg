"""Read-only on-chain token & pool risk scanner (PTESG v1.7.1).

Stdlib only. Strictly read-only and non-custodial: the ONLY network calls are HTTPS GETs to two
allowlisted public APIs (DexScreener and GoPlus Security), with URLs built from constants plus a
validated chain + address. No API keys, no request bodies, no user-supplied URLs, no redirects
followed. Every result is informational only, not financial advice.

Offline mode: load_token_risk_from_file(path) evaluates a JSON fixture of the form
{"chain": ..., "address": ..., "dexscreener": <DexScreener response>, "goplus": <GoPlus response>}
with zero network access.
"""
from __future__ import annotations

import json
import math
import re
import time
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field

from execution import BLOCK, PASS, WARN, worst

INFO = "INFO"
VERSION = "1.7.1"
USER_AGENT = "pretrade-guard/1.7.1 (read-only research)"
DEFAULT_TIMEOUT = 10.0
MAX_RESPONSE_BYTES = 4_000_000
DISCLAIMER = "Informational only - strictly read-only, non-custodial, zero keys, not financial advice."

# chain name -> GoPlus chain id (None = Solana endpoint). DexScreener uses the chain names directly.
CHAINS = {
    "ethereum": "1",
    "bsc": "56",
    "polygon": "137",
    "arbitrum": "42161",
    "optimism": "10",
    "base": "8453",
    "avalanche": "43114",
    "solana": None,
}
EVM_ADDRESS_RE = re.compile(r"^0x[a-fA-F0-9]{40}$")
SOLANA_ADDRESS_RE = re.compile(r"^[1-9A-HJ-NP-Za-km-z]{32,44}$")

DEXSCREENER_TOKENS_URL = "https://api.dexscreener.com/latest/dex/tokens/{address}"
GOPLUS_EVM_URL = "https://api.gopluslabs.io/api/v1/token_security/{chain_id}?contract_addresses={address}"
GOPLUS_SOLANA_URL = "https://api.gopluslabs.io/api/v1/solana/token_security?contract_addresses={address}"
ALLOWED_HOSTS = frozenset({"api.dexscreener.com", "api.gopluslabs.io"})

# Scoring thresholds (deterministic).
BLOCK_LIQUIDITY_USD = 10_000.0
WARN_LIQUIDITY_USD = 100_000.0
BLOCK_TAX_PCT = 15.0
WARN_TAX_PCT = 5.0
WARN_TOP10_PCT = 50.0
WARN_PAIR_AGE_HOURS = 24.0
WARN_PRICE_DROP_24H_PCT = -50.0
WARN_FDV_LIQUIDITY_RATIO = 100.0
# v1.5 large-cap tuning: established tokens that trade mostly on CEXs have huge FDV/DEX-liquidity ratios.
# FDV/liquidity is flagged when ratio > 100 AND total DEX liquidity < $5M, or ALWAYS when ratio > 500.
DEEP_LIQUIDITY_USD = 5_000_000.0
EXTREME_FDV_LIQUIDITY_RATIO = 500.0

# Fields that identify a direct (un-enveloped) GoPlus token-security record (EVM and Solana).
GOPLUS_RECORD_FIELDS = frozenset({
    "is_honeypot", "is_open_source", "buy_tax", "sell_tax", "is_proxy", "is_mintable", "cannot_sell_all",
    "cannot_buy", "owner_change_balance", "hidden_owner", "selfdestruct", "external_call", "transfer_pausable",
    "is_blacklisted", "slippage_modifiable", "can_take_back_ownership", "holders", "lp_holders", "mintable",
    "freezable", "closable", "non_transferable", "transfer_fee", "transfer_hook", "metadata",
    "balance_mutable_authority", "default_account_state_upgradable", "trusted_token", "trust_list",
})

BURN_ADDRESSES = frozenset({
    "0x0000000000000000000000000000000000000000",
    "0x000000000000000000000000000000000000dead",
    "0xdead000000000000000042069420694206942069",
    "11111111111111111111111111111111",
    "1nc1nerator11111111111111111111111111111111",
})
_BURN_TAG_RE = re.compile(r"(burn|dead|null|zero address|black ?hole|incinerator)", re.I)

# Weights for the 0-100 risk score (higher = riskier). Unlisted codes use the severity default.
SEVERITY_WEIGHT = {BLOCK: 45, WARN: 12, INFO: 0}
CODE_WEIGHT = {
    "LOW_LIQUIDITY": 15, "MODERATE_TAX": 15, "NOT_OPEN_SOURCE": 15, "HIDDEN_OWNER": 15,
    "CAN_TAKE_BACK_OWNERSHIP": 15, "PRICE_CRASH_24H": 15, "PROXY_CONTRACT": 10, "MINTABLE": 10,
    "HOLDER_CONCENTRATION": 12, "NEW_PAIR": 12, "FDV_LIQUIDITY_RATIO": 8, "PARTIAL_COVERAGE": 10,
    "NO_COVERAGE": 50, "TRANSFER_PAUSABLE": 8, "BLACKLIST_FUNCTION": 8, "TAX_MODIFIABLE": 8,
    "SOL_FREEZE_AUTHORITY": 12, "SOL_CLOSABLE": 8, "SOL_TRANSFER_FEE": 8, "SOL_TRANSFER_HOOK": 8,
}
BLOCK_SCORE_FLOOR = 80


@dataclass
class RiskFinding:
    severity: str   # INFO | WARN | BLOCK
    code: str
    detail: str


@dataclass
class TokenRiskReport:
    chain: str
    address: str
    verdict: str
    risk_score: int
    findings: list = field(default_factory=list)
    market_summary: dict = field(default_factory=dict)
    contract_summary: dict = field(default_factory=dict)
    sources: dict = field(default_factory=dict)
    generated_at: int = 0
    version: str = VERSION
    disclaimer: str = DISCLAIMER

    def to_dict(self) -> dict:
        return _sanitize(asdict(self))


# ---------------------------------------------------------------- validation
def validate_chain(chain) -> str:
    if not isinstance(chain, str):
        raise ValueError("chain must be a string")
    c = chain.strip().lower()
    if c not in CHAINS:
        raise ValueError(f"unsupported chain {chain[:32]!r}; supported: {', '.join(CHAINS)}")
    return c


def validate_address(address, chain: str) -> str:
    c = validate_chain(chain)
    if not isinstance(address, str):
        raise ValueError("address must be a string")
    a = address  # no stripping: strict match only
    if c == "solana":
        if not SOLANA_ADDRESS_RE.fullmatch(a):
            raise ValueError("invalid Solana address (expected base58, 32-44 chars)")
        return a
    if not EVM_ADDRESS_RE.fullmatch(a):
        raise ValueError("invalid EVM address (expected 0x + 40 hex chars)")
    return a


def validate_target(chain, address) -> tuple[str, str]:
    c = validate_chain(chain)
    return c, validate_address(address, c)


def _same(a, b, chain: str) -> bool:
    if not isinstance(a, str) or not isinstance(b, str):
        return False
    return a == b if chain == "solana" else a.lower() == b.lower()


# ---------------------------------------------------------------- read-only HTTP (GET, allowlisted)
class _RefuseRedirects(urllib.request.HTTPRedirectHandler):
    """Never follow redirects: a 3xx from an allowlisted API must not steer us to another host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = urllib.request.build_opener(_RefuseRedirects())


def _check_allowlisted(url: str) -> None:
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "https" or parts.hostname not in ALLOWED_HOSTS or parts.username or parts.port:
        raise ValueError("refusing non-allowlisted URL")


def _http_get_json(url: str, timeout: float = DEFAULT_TIMEOUT):
    """GET an allowlisted public JSON endpoint (no body, no credentials, size-capped)."""
    _check_allowlisted(url)
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    with _OPENER.open(req, timeout=timeout) as resp:
        raw = resp.read(MAX_RESPONSE_BYTES + 1)
    if len(raw) > MAX_RESPONSE_BYTES:
        raise RuntimeError("response too large")
    return json.loads(raw.decode("utf-8"))


def dexscreener_url(chain: str, address: str) -> str:
    c, a = validate_target(chain, address)
    return DEXSCREENER_TOKENS_URL.format(address=urllib.parse.quote(a, safe=""))


def goplus_url(chain: str, address: str) -> str:
    c, a = validate_target(chain, address)
    q = urllib.parse.quote(a.lower() if c != "solana" else a, safe="")
    if c == "solana":
        return GOPLUS_SOLANA_URL.format(address=q)
    return GOPLUS_EVM_URL.format(chain_id=CHAINS[c], address=q)


def fetch_dexscreener(chain: str, address: str, timeout: float = DEFAULT_TIMEOUT):
    return _http_get_json(dexscreener_url(chain, address), timeout=timeout)


def fetch_goplus(chain: str, address: str, timeout: float = DEFAULT_TIMEOUT):
    return _http_get_json(goplus_url(chain, address), timeout=timeout)


# ---------------------------------------------------------------- parsing helpers
def _num(v) -> float | None:
    if v is None or isinstance(v, bool):
        return None
    try:
        x = float(v)
    except (TypeError, ValueError):
        return None
    return x if math.isfinite(x) else None


def _flag(v) -> bool | None:
    """GoPlus flags are "0"/"1" strings (sometimes ints, sometimes {"status": "1"}); '' or missing = unknown."""
    if isinstance(v, dict):
        v = v.get("status")
    if v is None or v == "":
        return None
    if isinstance(v, bool):
        return v
    s = str(v).strip()
    if s in ("1", "1.0", "true", "True"):
        return True
    if s in ("0", "0.0", "false", "False"):
        return False
    return None


def _sanitize(o):
    if isinstance(o, float):
        return o if math.isfinite(o) else None
    if isinstance(o, dict):
        return {k: _sanitize(v) for k, v in o.items()}
    if isinstance(o, (list, tuple)):
        return [_sanitize(v) for v in o]
    return o


def parse_dexscreener(payload, chain: str, address: str, now: float | None = None) -> dict | None:
    """Summarise DexScreener pairs where the token is the BASE token on the requested chain.
    Returns None when the payload is unusable (treated as source unavailable)."""
    if not isinstance(payload, dict) or ("pairs" not in payload and "schemaVersion" not in payload):
        return None
    pairs = payload.get("pairs") or []
    if not isinstance(pairs, list):
        return None
    now = time.time() if now is None else float(now)
    base_pairs, quote_pairs = [], 0
    for p in pairs:
        if not isinstance(p, dict) or str(p.get("chainId", "")).lower() != chain:
            continue
        base = (p.get("baseToken") or {}).get("address")
        quote = (p.get("quoteToken") or {}).get("address")
        if _same(base, address, chain):
            base_pairs.append(p)
        elif _same(quote, address, chain):
            quote_pairs += 1

    def liq(p):
        return _num((p.get("liquidity") or {}).get("usd")) or 0.0

    total_liq = sum(liq(p) for p in base_pairs)
    vol = sum(_num((p.get("volume") or {}).get("h24")) or 0.0 for p in base_pairs)
    summary = {
        "pair_count": len(base_pairs), "quote_side_pair_count": quote_pairs,
        "top_pair": None, "dex": None, "quote_symbol": None, "token_symbol": None, "token_name": None,
        "price_usd": None, "total_liquidity_usd": round(total_liq, 2), "volume_24h_usd": round(vol, 2),
        "fdv_usd": None, "market_cap_usd": None, "pair_age_hours": None, "price_change_24h_pct": None,
        "pair_url": None,
    }
    if not base_pairs:
        return summary
    top = max(base_pairs, key=liq)
    labels = top.get("labels") or []
    dex = str(top.get("dexId") or "?")
    if isinstance(labels, list) and labels:
        dex += " " + "/".join(str(x) for x in labels[:3])
    created = _num(top.get("pairCreatedAt"))
    age = None
    if created and created > 0:
        age = max(0.0, (now - created / 1000.0) / 3600.0)
    url = top.get("url")
    summary.update({
        "top_pair": top.get("pairAddress"), "dex": dex,
        "quote_symbol": (top.get("quoteToken") or {}).get("symbol"),
        "token_symbol": (top.get("baseToken") or {}).get("symbol"),
        "token_name": (top.get("baseToken") or {}).get("name"),
        "price_usd": _num(top.get("priceUsd")), "fdv_usd": _num(top.get("fdv")),
        "market_cap_usd": _num(top.get("marketCap")),
        "pair_age_hours": None if age is None else round(age, 2),
        "price_change_24h_pct": _num((top.get("priceChange") or {}).get("h24")),
        "pair_url": url if isinstance(url, str) and url.startswith("https://dexscreener.com/") else None,
    })
    return summary


def _goplus_record(payload, chain: str, address: str):
    """Return (record_dict | None, status) where status is ok | no-record | unavailable."""
    if not isinstance(payload, dict):
        return None, "unavailable"
    if "result" not in payload and "code" not in payload:
        # A fixture may hold the record directly, but only if it looks like a GoPlus token-security record.
        # Gateway / error objects such as {"message": "bad gateway"} must NOT be scored as a clean contract.
        if not payload:
            return None, "no-record"
        return (payload, "ok") if GOPLUS_RECORD_FIELDS & payload.keys() else (None, "unavailable")
    if payload.get("code") not in (1, "1", None):
        return None, "unavailable"  # e.g. 4029 rate limit
    result = payload.get("result")
    if not isinstance(result, dict) or not result:
        return None, "no-record"
    for k, v in result.items():
        if _same(k, address, chain) and isinstance(v, dict):
            return v, "ok"
    if len(result) == 1:
        v = next(iter(result.values()))
        if isinstance(v, dict) and v:
            return v, "ok"
    return None, "no-record"


def _pct(v) -> float | None:
    x = _num(v)
    return None if x is None else round(x * 100.0, 4)


def _is_burn(h: dict) -> bool:
    addr = str(h.get("address") or h.get("account") or "")
    if addr.lower() in BURN_ADDRESSES or addr in BURN_ADDRESSES:
        return True
    return bool(_BURN_TAG_RE.search(str(h.get("tag") or "")))


def _top10_pct(holders) -> float | None:
    if not isinstance(holders, list) or not holders:
        return None
    vals = []
    for h in holders:
        if not isinstance(h, dict) or _is_burn(h):
            continue
        p = _num(h.get("percent"))
        if p is not None:
            vals.append(p)
    vals.sort(reverse=True)
    return round(sum(vals[:10]) * 100.0, 4)


def _lp_locked_pct(lp_holders) -> float | None:
    if not isinstance(lp_holders, list) or not lp_holders:
        return None
    tot = 0.0
    for h in lp_holders:
        if not isinstance(h, dict):
            continue
        p = _num(h.get("percent")) or 0.0
        if _flag(h.get("is_locked")) or _is_burn(h):
            tot += p
    return round(min(tot, 1.0) * 100.0, 4)


def parse_goplus(payload, chain: str, address: str) -> tuple[dict | None, str]:
    rec, status = _goplus_record(payload, chain, address)
    if rec is None:
        return None, status
    if chain == "solana":
        fee = rec.get("transfer_fee")
        hooks = rec.get("transfer_hook")
        meta = rec.get("metadata") if isinstance(rec.get("metadata"), dict) else {}
        summary = {
            "token_name": meta.get("name"), "token_symbol": meta.get("symbol"),
            "open_source": None, "honeypot": None, "buy_tax_pct": None, "sell_tax_pct": None,
            "proxy": None, "mintable": _flag(rec.get("mintable")), "hidden_owner": None,
            "can_take_back_ownership": None, "cannot_sell_all": _flag(rec.get("non_transferable")),
            "cannot_buy": None, "selfdestruct": None, "transfer_pausable": None, "blacklist": None,
            "tax_modifiable": None, "freezable": _flag(rec.get("freezable")), "closable": _flag(rec.get("closable")),
            "balance_mutable": _flag(rec.get("balance_mutable_authority")),
            "transfer_fee": bool(fee) if isinstance(fee, dict) else None,
            "transfer_hook": bool(hooks) if isinstance(hooks, list) else None,
            "holder_count": int(_num(rec.get("holder_count")) or 0) or None,
            "top10_holder_pct": _top10_pct(rec.get("holders")), "lp_locked_pct": _lp_locked_pct(rec.get("lp_holders")),
            "owner_address": None, "trusted_token": _flag(rec.get("trusted_token")),
        }
        return summary, "ok"
    summary = {
        "token_name": rec.get("token_name"), "token_symbol": rec.get("token_symbol"),
        "open_source": _flag(rec.get("is_open_source")), "honeypot": _flag(rec.get("is_honeypot")),
        "buy_tax_pct": _pct(rec.get("buy_tax")), "sell_tax_pct": _pct(rec.get("sell_tax")),
        "proxy": _flag(rec.get("is_proxy")), "mintable": _flag(rec.get("is_mintable")),
        "hidden_owner": _flag(rec.get("hidden_owner")),
        "can_take_back_ownership": _flag(rec.get("can_take_back_ownership")),
        "cannot_sell_all": _flag(rec.get("cannot_sell_all")), "cannot_buy": _flag(rec.get("cannot_buy")),
        "selfdestruct": _flag(rec.get("selfdestruct")), "transfer_pausable": _flag(rec.get("transfer_pausable")),
        "blacklist": _flag(rec.get("is_blacklisted")), "tax_modifiable": _flag(rec.get("slippage_modifiable")),
        "holder_count": int(_num(rec.get("holder_count")) or 0) or None,
        "top10_holder_pct": _top10_pct(rec.get("holders")), "lp_locked_pct": _lp_locked_pct(rec.get("lp_holders")),
        "owner_address": rec.get("owner_address") if isinstance(rec.get("owner_address"), str) else None,
        "trusted_token": _flag(rec.get("trust_list")),
    }
    return summary, "ok"


# ---------------------------------------------------------------- scoring
def score_findings(findings: list) -> tuple[str, int]:
    verdict = PASS
    score = 0
    for f in findings:
        if f.severity in (WARN, BLOCK):
            verdict = worst(verdict, f.severity)
            score += CODE_WEIGHT.get(f.code, SEVERITY_WEIGHT[f.severity])
    if verdict == BLOCK:
        score = max(score, BLOCK_SCORE_FLOOR)
    return verdict, int(min(100, max(0, score)))


def evaluate(chain: str, address: str, dex_payload, goplus_payload, now: float | None = None,
             dex_status: str | None = None, goplus_status: str | None = None) -> TokenRiskReport:
    """Pure, deterministic scoring of already-fetched public data (None payload = source unavailable)."""
    chain, address = validate_target(chain, address)
    now = time.time() if now is None else float(now)
    findings: list[RiskFinding] = []

    def add(sev, code, detail):
        findings.append(RiskFinding(sev, code, detail))

    market = parse_dexscreener(dex_payload, chain, address, now=now) if dex_payload is not None else None
    if goplus_payload is not None:
        contract, gp_status = parse_goplus(goplus_payload, chain, address)
    else:
        contract, gp_status = None, "unavailable"
    sources = {"dexscreener": "ok" if market is not None else (dex_status or "unavailable"),
               "goplus": gp_status if contract is None else "ok"}
    if contract is None and goplus_status:
        sources["goplus"] = goplus_status

    # ---- coverage
    if market is None and contract is None:
        add(WARN, "NO_COVERAGE", "neither DexScreener nor GoPlus returned usable data; token could not be assessed")
    elif market is None:
        add(WARN, "PARTIAL_COVERAGE", "DexScreener market data unavailable; liquidity/age/price checks skipped")
    elif contract is None:
        if sources["goplus"] == "no-record":
            add(WARN, "PARTIAL_COVERAGE", "GoPlus has no security record for this token; contract checks skipped")
        else:
            add(WARN, "PARTIAL_COVERAGE", "GoPlus contract-security data unavailable; contract checks skipped")

    # ---- contract (GoPlus)
    if contract is not None:
        c = contract
        if c.get("honeypot"):
            add(BLOCK, "HONEYPOT", "GoPlus flags the token as a honeypot (buys may never be sellable)")
        if c.get("cannot_sell_all"):
            add(BLOCK, "CANNOT_SELL_ALL", "holders cannot sell their full balance" if chain != "solana"
                else "token is non-transferable (cannot be sold)")
        if c.get("cannot_buy"):
            add(BLOCK, "CANNOT_BUY", "token cannot be bought")
        if c.get("selfdestruct"):
            add(BLOCK, "SELFDESTRUCT", "contract can self-destruct")
        if c.get("balance_mutable"):
            add(BLOCK, "SOL_BALANCE_MUTABLE", "an authority can modify holder balances")
        for side in ("buy", "sell"):
            tax = c.get(f"{side}_tax_pct")
            if tax is None:
                continue
            if tax >= BLOCK_TAX_PCT:
                add(BLOCK, "HIGH_TAX", f"{side} tax {tax:g}% >= {BLOCK_TAX_PCT:g}%")
            elif tax >= WARN_TAX_PCT:
                add(WARN, "MODERATE_TAX", f"{side} tax {tax:g}% in [{WARN_TAX_PCT:g}%, {BLOCK_TAX_PCT:g}%)")
        if c.get("open_source") is False:
            add(WARN, "NOT_OPEN_SOURCE", "contract source is not verified / open source")
        if c.get("proxy"):
            add(WARN, "PROXY_CONTRACT", "upgradeable proxy: logic can be changed after you buy")
        if c.get("mintable"):
            add(WARN, "MINTABLE", "supply can be minted (dilution risk)")
        if c.get("hidden_owner"):
            add(WARN, "HIDDEN_OWNER", "contract has a hidden owner")
        if c.get("can_take_back_ownership"):
            add(WARN, "CAN_TAKE_BACK_OWNERSHIP", "ownership can be reclaimed after renouncing")
        if c.get("transfer_pausable"):
            add(WARN, "TRANSFER_PAUSABLE", "transfers can be paused by the owner")
        if c.get("blacklist"):
            add(WARN, "BLACKLIST_FUNCTION", "contract can blacklist addresses")
        if c.get("tax_modifiable"):
            add(WARN, "TAX_MODIFIABLE", "owner can change buy/sell tax")
        if c.get("freezable"):
            add(WARN, "SOL_FREEZE_AUTHORITY", "freeze authority is set (accounts can be frozen)")
        if c.get("closable"):
            add(WARN, "SOL_CLOSABLE", "mint can be closed by an authority")
        if c.get("transfer_fee"):
            add(WARN, "SOL_TRANSFER_FEE", "Token-2022 transfer fee is configured")
        if c.get("transfer_hook"):
            add(WARN, "SOL_TRANSFER_HOOK", "Token-2022 transfer hook is configured (custom transfer logic)")
        top10 = c.get("top10_holder_pct")
        if top10 is not None and top10 >= WARN_TOP10_PCT:
            add(WARN, "HOLDER_CONCENTRATION", f"top-10 holders own {top10:.1f}% (burn addresses excluded) >= {WARN_TOP10_PCT:g}%")

    # ---- market (DexScreener)
    if market is not None:
        m = market
        liq = m["total_liquidity_usd"] or 0.0
        if m["pair_count"] == 0:
            add(BLOCK, "NO_LIQUIDITY_PAIRS", f"no DEX pairs found for this token on {chain} (nothing to trade against)")
        else:
            if liq < BLOCK_LIQUIDITY_USD:
                add(BLOCK, "VERY_LOW_LIQUIDITY", f"total DEX liquidity \x24{liq:,.0f} < \x24{BLOCK_LIQUIDITY_USD:,.0f}")
            elif liq < WARN_LIQUIDITY_USD:
                add(WARN, "LOW_LIQUIDITY", f"total DEX liquidity \x24{liq:,.0f} < \x24{WARN_LIQUIDITY_USD:,.0f}")
            age = m["pair_age_hours"]
            if age is not None and age < WARN_PAIR_AGE_HOURS:
                add(WARN, "NEW_PAIR", f"top pair is only {age:.1f}h old (< {WARN_PAIR_AGE_HOURS:g}h)")
            chg = m["price_change_24h_pct"]
            if chg is not None and chg <= WARN_PRICE_DROP_24H_PCT:
                add(WARN, "PRICE_CRASH_24H", f"24h price change {chg:g}% <= {WARN_PRICE_DROP_24H_PCT:g}%")
            fdv = m["fdv_usd"]
            if fdv is not None and liq > 0:
                ratio = fdv / liq
                if ratio > EXTREME_FDV_LIQUIDITY_RATIO:
                    add(WARN, "FDV_LIQUIDITY_RATIO", f"FDV/liquidity ratio {ratio:,.0f}x > {EXTREME_FDV_LIQUIDITY_RATIO:g}x "
                        "(extreme: exit liquidity is tiny relative to valuation, even for large caps)")
                elif ratio > WARN_FDV_LIQUIDITY_RATIO and liq < DEEP_LIQUIDITY_USD:
                    add(WARN, "FDV_LIQUIDITY_RATIO", f"FDV/liquidity ratio {ratio:,.0f}x > {WARN_FDV_LIQUIDITY_RATIO:g}x "
                        f"with only \x24{liq:,.0f} DEX liquidity (< \x24{DEEP_LIQUIDITY_USD:,.0f}): thin exit liquidity relative to valuation")

    if not any(f.severity in (WARN, BLOCK) for f in findings):
        add(INFO, "TOKEN_NO_FLAGS", "no risk flags from public market + contract data (not a guarantee of safety)")

    verdict, score = score_findings(findings)
    return TokenRiskReport(chain=chain, address=address, verdict=verdict, risk_score=score,
                           findings=[asdict(f) for f in findings],
                           market_summary=dict(market) if market is not None else {},
                           contract_summary=dict(contract) if contract is not None else {},
                           sources=sources, generated_at=int(now))


def analyze_token(chain: str, address: str, timeout: float = DEFAULT_TIMEOUT, now: float | None = None,
                  fetch_dex=None, fetch_gp=None) -> TokenRiskReport:
    """Live, read-only analysis. Each source fails independently (partial coverage, never a crash)."""
    chain, address = validate_target(chain, address)
    fetch_dex = fetch_dex or fetch_dexscreener
    fetch_gp = fetch_gp or fetch_goplus
    try:
        dex = fetch_dex(chain, address, timeout=timeout)
    except (OSError, ValueError, RuntimeError):  # URLError/HTTPError/timeouts are OSError; bad JSON is ValueError
        dex = None
    try:
        gp = fetch_gp(chain, address, timeout=timeout)
    except (OSError, ValueError, RuntimeError):
        gp = None
    return evaluate(chain, address, dex, gp, now=now)


def load_token_risk_from_file(path: str, chain: str | None = None, address: str | None = None,
                              now: float | None = None) -> TokenRiskReport:
    """Offline evaluation of a fixture {"chain", "address", "dexscreener", "goplus"[, "now"]} (zero network)."""
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict) or ("dexscreener" not in data and "goplus" not in data):
        raise ValueError("fixture must be a JSON object with 'dexscreener' and/or 'goplus' keys")
    chain = chain or data.get("chain") or "ethereum"
    address = address or data.get("address")
    if not address:
        raise ValueError("no address: pass --address or include 'address' in the fixture")
    if now is None and _num(data.get("now")) is not None:
        now = _num(data.get("now"))
    report = evaluate(chain, address, data.get("dexscreener"), data.get("goplus"), now=now)
    report.sources = {k: ("fixture" if v == "ok" else v) for k, v in report.sources.items()}
    return report


# ---------------------------------------------------------------- text output
def _money(x) -> str:
    return "n/a" if x is None else f"\x24{x:,.2f}"


def _yn(x) -> str:
    return "n/a" if x is None else ("yes" if x else "no")


def format_report(r: TokenRiskReport, icon: dict | None = None) -> str:
    icon = icon or {"PASS": "[PASS] ", "WARN": "[WARN] ", "BLOCK": "[BLOCK]"}
    m, c = r.market_summary, r.contract_summary
    name = c.get("token_symbol") or m.get("token_symbol") or "?"
    lines = [f"TOKEN RISK  {name} on {r.chain}  {r.address}   -> {icon[r.verdict]}  risk score {r.risk_score}/100",
             f"  sources        : dexscreener={r.sources.get('dexscreener')}  goplus={r.sources.get('goplus')}"]
    if m:
        age = m.get("pair_age_hours")
        chg = m.get("price_change_24h_pct")
        lines += [
            f"  top pair       : {m.get('top_pair') or 'n/a'} ({m.get('dex') or 'n/a'}, vs {m.get('quote_symbol') or '?'})",
            f"  price          : {_money(m.get('price_usd'))}   24h change: {'n/a' if chg is None else f'{chg:g}%'}",
            f"  liquidity      : {_money(m.get('total_liquidity_usd'))} across {m.get('pair_count')} pair(s)   "
            f"24h volume: {_money(m.get('volume_24h_usd'))}",
            f"  FDV            : {_money(m.get('fdv_usd'))}   pair age: {'n/a' if age is None else f'{age:,.1f}h'}",
        ]
    if c:
        def tax(k):
            return "n/a" if c.get(k) is None else f"{c[k]:g}%"

        def pct(k):
            return "n/a" if c.get(k) is None else f"{c[k]:.2f}%"
        lines += [
            f"  contract       : open-source={_yn(c.get('open_source'))} honeypot={_yn(c.get('honeypot'))} "
            f"proxy={_yn(c.get('proxy'))} mintable={_yn(c.get('mintable'))} hidden-owner={_yn(c.get('hidden_owner'))}",
            f"  tax            : buy {tax('buy_tax_pct')} / sell {tax('sell_tax_pct')}   "
            f"top-10 holders: {pct('top10_holder_pct')}   LP locked: {pct('lp_locked_pct')}",
        ]
    for f in r.findings:
        lines.append(f"  - {f['severity']:<5} {f['code']}: {f['detail']}")
    lines.append(f"  {r.disclaimer}")
    return "\n".join(lines)
