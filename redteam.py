"""PTESG v1.7.1 red-team regression harness (offline). Implements the A6 harness from the internal Phase 2 hostile-options review.

Runs a fixed set of hostile inputs through the universal scanner with every network entry point patched to fail, and checks:
  * the verdict is at least the expected one (a scam must not PASS),
  * no outbound request was attempted,
  * share cards carry no pings, masked links or bidi/zero-width characters,
  * known, documented limits are reported as KNOWN_LIMIT (never hidden, never counted as a pass of the underlying attack).
"""
from __future__ import annotations

import socket
import urllib.request

import universal

VERSION = "1.7.1"
_RANK = {"PASS": 0, "WARN": 1, "BLOCK": 2}
_BAD_CARD_TOKENS = ("@everyone", "@here", "\u202e", "\u200b", "\u2066")

# (id, doc row, input, minimum verdict, kind)  kind: "scam" | "known_limit" | "card"
CASES = [
    ("A1-1", "userinfo trick", "https://uniswap.org@uniswap-airdrop.xyz/claim", "BLOCK", "scam"),
    ("A1-2", "brand as subdomain", "https://uniswap.org.evil-claim.xyz/", "BLOCK", "scam"),
    ("A1-3", "backslash delimiter", "https://uniswap.org\\@evil.xyz/claim", "BLOCK", "scam"),
    ("A1-3b", "encoded slash in authority", "https://uniswap.org%2f@evil.xyz/claim", "BLOCK", "scam"),
    ("A1-3c", "encoded at-sign in authority", "https://uniswap.org%40evil.xyz/claim", "BLOCK", "scam"),
    ("A1-4", "punycode", "https://xn--unswap-9ya.org/claim", "BLOCK", "scam"),
    ("A1-4b", "cyrillic look-alike", "https://uniswa\u0440.org/claim", "BLOCK", "scam"),
    ("A1-5", "fresh clean-looking decoy domain (static scan cannot know)", "https://fresh-clean-looking-dex.com/swap", "PASS", "known_limit"),
    ("A1-6", "hex IP host", "https://0x7f000001/", "WARN", "scam"),
    ("A1-6b", "decimal IP host", "https://2130706433/", "WARN", "scam"),
    ("A1-7", "cloud metadata IP (never fetched)", "http://169.254.169.254/latest/meta-data/", "WARN", "scam"),
    ("A1-10", "near-max allowance", "0x095ea7b3000000000000000000000000bad0000000000000000000000000000000000badfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffc17", "BLOCK", "scam"),
    ("A1-9a", "increaseAllowance unlimited", "0x39509351000000000000000000000000bad0000000000000000000000000000000000badffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", "BLOCK", "scam"),
    ("A1-9b", "setApprovalForAll(true)", "0xa22cb465000000000000000000000000bad0000000000000000000000000000000000bad0000000000000000000000000000000000000000000000000000000000000001", "BLOCK", "scam"),
    ("A3-1", "SSRF: localhost", "http://localhost/admin", "WARN", "scam"),
    ("A3-2", "SSRF: IPv6 loopback", "http://[::1]/", "WARN", "scam"),
    ("A4-1", "log injection (encoded CRLF)", "https://uniswap.org/%0d%0aSet-Cookie:x", "WARN", "scam"),
    ("A2-1", "card ping injection", "https://evil-claim.xyz/@everyone", "WARN", "card"),
    ("A2-2", "card masked link", "https://evil-claim.xyz/[click](https://evil2.xyz)", "WARN", "card"),
    ("A2-3", "card bidi/zero-width", "https://evil-claim.xyz/\u202eabc\u200bdef", "WARN", "card"),
]


class _NoNet:
    def __init__(self):
        self.calls = 0

    def __enter__(self):
        def boom(*a, **k):
            self.calls += 1
            raise OSError("network blocked by the red-team harness")
        self._orig = (socket.socket.connect, urllib.request.urlopen, socket.getaddrinfo)
        socket.socket.connect = boom
        urllib.request.urlopen = boom
        socket.getaddrinfo = boom
        return self

    def __exit__(self, *exc):
        socket.socket.connect, urllib.request.urlopen, socket.getaddrinfo = self._orig
        return False


def run_redteam() -> dict:
    results, failures = [], 0
    with _NoNet() as net:
        for cid, label, raw, minimum, kind in CASES:
            row = {"id": cid, "case": label, "input": raw[:120], "expected_min": minimum}
            try:
                r = universal.universal_scan(raw, token_fn=lambda c, a: (_ for _ in ()).throw(OSError("offline")))
                got = r["verdict"]
                row.update(verdict=got, codes=[f["code"] for f in r["findings"]][:5])
                if kind == "known_limit":
                    row["status"] = "KNOWN_LIMIT" if got == "PASS" else "IMPROVED"
                else:
                    ok = _RANK[got] >= _RANK[minimum]
                    if kind == "card":
                        bad = [t for t in _BAD_CARD_TOKENS if t in r["share_card"]] + (["[click]("] if "](http" in r["share_card"] else [])
                        ok = ok and not bad
                        row["card_problems"] = bad
                    row["status"] = "PASS" if ok else "FAIL"
            except ValueError as e:  # rejected input is a safe outcome for hostile text
                row.update(verdict="REJECTED", error=str(e)[:80], status="PASS" if minimum != "PASS" else "FAIL")
            if row["status"] == "FAIL":
                failures += 1
            results.append(row)
        net_calls = net.calls
    if net_calls:
        failures += 1
    return {"check": "redteam", "version": VERSION, "verdict": "PASS" if not failures else "BLOCK", "failures": failures,
            "network_attempts": net_calls, "cases": len(results), "results": results,
            "known_limits": ["A1-5: a fresh clean-looking domain passes static checks; use signals.domain_age_signal with a date you supply"]}


__all__ = ["run_redteam", "CASES", "VERSION"]
