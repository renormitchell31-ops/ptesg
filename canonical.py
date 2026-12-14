"""PTESG v1.7.1 canonical-token identity check (offline).

Closes red-team gap A1-8: a copycat token that reuses the symbol of a famous token. The built-in list is a SMALL STARTER
SET of widely published addresses; always confirm against the issuer's own documentation. Extend or override it with
--registry FILE (JSON: {"<chain>": {"<SYMBOL>": "0x..."}}). Static: no lookups of any kind.
"""
from __future__ import annotations

import json
import re

from execution import BLOCK, WARN
from security import Finding, ScanReport, _verdict_from

VERSION = "1.7.1"
_ADDR = re.compile(r"^0x[0-9a-fA-F]{40}$")

CANONICAL_TOKENS: dict[str, dict[str, str]] = {
    "ethereum": {
        "USDC": "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
        "USDT": "0xdAC17F958D2ee523a2206206994597C13D831ec7",
        "DAI": "0x6B175474E89094C44Da98b954EedeAC495271d0F",
        "WETH": "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2",
        "WBTC": "0x2260FAC5E5542a773Aa44fBCfeDf7C193bc2C599",
        "UNI": "0x1f9840a85d5aF5bf1D1762F925BDADdC4201F984",
        "LINK": "0x514910771AF9Ca656af840dff83E8264EcF986CA",
    },
    "arbitrum": {
        "USDC": "0xaf88d065e77c8cC2239327C5EDb3A432268e5831",
        "USDC.E": "0xFF970A61A04b1cA14834A43f5dE4533eBDDB5CC8",
        "USDT": "0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9",
        "WETH": "0x82aF49447D8a07e3bd95BD0d56f35241523fBab1",
        "WBTC": "0x2f2a2543B76A4166549F7aaB2e75Bef0aefC5B0f",
        "ARB": "0x912CE59144191C1204E64559FE8253a0e49E6548",
        "DAI": "0xDA10009cBd5D07dd0CeCc66161FC93D7c9000da1",
        "LINK": "0xf97f4df75117a78c1A5a0DBb814Af92458539FB4",
        "UNI": "0xFa7F8980b0f1E64A2062791cc3b0871572f1F7f0",
    },
    "base": {
        "USDC": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        "WETH": "0x4200000000000000000000000000000000000006",
    },
    "optimism": {
        "USDC": "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85",
        "WETH": "0x4200000000000000000000000000000000000006",
    },
}


def load_registry(path: str | None) -> dict:
    reg = {c: dict(t) for c, t in CANONICAL_TOKENS.items()}
    if not path:
        return reg
    with open(path, encoding="utf-8") as fh:
        extra = json.load(fh)
    if not isinstance(extra, dict):
        raise ValueError("registry must be a JSON object {chain: {SYMBOL: address}}")
    for chain, toks in extra.items():
        if not isinstance(toks, dict):
            raise ValueError("registry entries must be {SYMBOL: address}")
        for sym, addr in toks.items():
            if not isinstance(addr, str) or not _ADDR.fullmatch(addr):
                raise ValueError(f"bad address for {chain}/{sym}")
            reg.setdefault(str(chain).lower(), {})[str(sym).upper()] = addr
    return reg


def check_token_identity(symbol: str, address: str, chain: str = "ethereum", registry: dict | None = None) -> ScanReport:
    """Is this (symbol, address, chain) the canonical token, a fake with a famous symbol, or simply unknown?"""
    reg = registry or CANONICAL_TOKENS
    if not isinstance(symbol, str) or not symbol.strip() or len(symbol) > 32:
        raise ValueError("symbol is required (max 32 characters)")
    if not isinstance(address, str) or not _ADDR.fullmatch(address.strip()):
        raise ValueError("address must be a 0x-prefixed 20-byte hex address")
    chain = (chain or "ethereum").strip().lower()
    addr = address.strip().lower()
    raw_sym = symbol.strip()
    sym = raw_sym.upper()
    f: list[Finding] = []
    details = {"symbol": raw_sym, "address": addr, "chain": chain, "canonical_address": None, "registry_chains": sorted(reg)}
    folded = sym
    if not raw_sym.isascii() or any(c.isdigit() for c in raw_sym) or sym != raw_sym.upper():
        try:
            import sentinel
            sk = sentinel.skeleton(raw_sym).upper()
        except Exception:  # pragma: no cover - sentinel is part of this package
            sk = ""
        known = {s.replace(".", "") for t in reg.values() for s in t}
        if sk and sk in known and sk != sym.replace(".", ""):
            f.append(Finding(BLOCK, "TOKEN_SYMBOL_HOMOGLYPH", f"symbol '{raw_sym}' imitates '{sk}' using look-alike characters"))
            folded = sk
    on_chain = reg.get(chain, {})
    canon = on_chain.get(folded)
    if canon:
        details["canonical_address"] = canon
        if canon.lower() == addr:
            if not f:
                f.append(Finding("INFO", "TOKEN_CANONICAL_MATCH", f"{folded} on {chain} matches the built-in canonical address (verify with the issuer too)"))
        else:
            elsewhere = [c for c, t in reg.items() if c != chain and t.get(folded, "").lower() == addr]
            if elsewhere:
                f.append(Finding(WARN, "TOKEN_WRONG_CHAIN",
                                 f"{addr} is the canonical {folded} on {elsewhere[0]}, but you said {chain} (there it should be {canon}): wrong network?"))
            else:
                f.append(Finding(BLOCK, "TOKEN_FAKE_CANONICAL",
                                 f"{folded} on {chain} should be {canon}, but you were given {addr}: likely a copycat token"))
    else:
        elsewhere = [c for c, t in reg.items() if c != chain and t.get(folded, "").lower() == addr]
        if elsewhere:
            f.append(Finding(WARN, "TOKEN_WRONG_CHAIN", f"that address is the canonical {folded} on {elsewhere[0]}, not on {chain}: bridged/wrapped or wrong network"))
        elif any(folded in t for t in reg.values()):
            f.append(Finding(WARN, "TOKEN_UNLISTED_ON_CHAIN",
                             f"{folded} is a well-known symbol but this chain has no canonical entry in the registry; confirm the address with the issuer"))
        else:
            f.append(Finding("INFO", "TOKEN_UNKNOWN_SYMBOL", f"{raw_sym} is not in the canonical registry; no identity claim is made (see token-risk for contract checks)"))
    return ScanReport("token_identity", _verdict_from(f), f, details)


__all__ = ["check_token_identity", "load_registry", "CANONICAL_TOKENS", "VERSION"]
