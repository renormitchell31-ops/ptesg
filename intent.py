"""PTESG v1.7.1 Declared Intent Manifest checker (offline).

A site publishes a tiny ptesg-intent.json listing the ONLY spenders, limits and maximum deadlines it will ever ask a wallet
to sign. This module checks a pasted Permit / Permit2 typed-data payload against that manifest (concept 3 of the PTESG
promo set). Static: nothing is fetched, signed or sent.

Manifest shape:
  {"manifest_version": "0.1", "site": "example.com", "requests_signatures": true,
   "eip2612_spenders": ["0x..."], "permit2_spenders": ["0x..."], "max_deadline_seconds": 1800,
   "max_amount": "1000000"}            # optional; the prototype nests these under "illustrative_example_for_other_sites"
"""
from __future__ import annotations

import time

import security
from execution import BLOCK, WARN
from security import Finding, ScanReport, _verdict_from, normalize_address

VERSION = "1.7.1"
MAX_LIST = 64


def normalize_manifest(m: dict) -> dict:
    if not isinstance(m, dict):
        raise ValueError("manifest must be a JSON object")
    body = m.get("illustrative_example_for_other_sites") if isinstance(m.get("illustrative_example_for_other_sites"), dict) else m
    out = {"site": str(m.get("site", ""))[:253], "requests_signatures": m.get("requests_signatures", True), "spenders": [],
           "max_deadline_seconds": None, "max_amount": None, "illustrative": body is not m}
    if not isinstance(out["requests_signatures"], bool):
        raise ValueError("requests_signatures must be true or false")
    for key in ("eip2612_spenders", "permit2_spenders"):
        lst = body.get(key, [])
        if not isinstance(lst, list) or len(lst) > MAX_LIST:
            raise ValueError(f"{key} must be a list of at most {MAX_LIST} addresses")
        for a in lst:
            n = normalize_address(a)
            if n is None:
                raise ValueError(f"{key} contains an invalid address")
            out["spenders"].append(n)
    md = body.get("max_deadline_seconds")
    if md is not None:
        if isinstance(md, bool) or not isinstance(md, int) or md <= 0:
            raise ValueError("max_deadline_seconds must be a positive integer")
        out["max_deadline_seconds"] = md
    ma = body.get("max_amount")
    if ma is not None:
        try:
            out["max_amount"] = int(str(ma), 10)
        except ValueError:
            raise ValueError("max_amount must be a decimal integer string") from None
    return out


def _amount(msg: dict) -> int | None:
    for path in (("value",), ("amount",), ("details", "amount")):
        cur = msg
        for k in path:
            cur = cur.get(k) if isinstance(cur, dict) else None
        if cur is not None:
            return security.parse_int(cur)
    return None


def check_intent(manifest: dict, typed_data: dict, origin: str | None = None, now: int | None = None) -> ScanReport:
    """Does this signature request match what the site declared it would ever ask for?"""
    m = normalize_manifest(manifest)
    f: list[Finding] = []
    details: dict = {"site": m["site"], "declared_spenders": m["spenders"], "max_deadline_seconds": m["max_deadline_seconds"],
                     "max_amount": None if m["max_amount"] is None else str(m["max_amount"])}
    if m["illustrative"]:
        f.append(Finding("INFO", "INTENT_ILLUSTRATIVE_MANIFEST", "manifest values come from an illustrative example block; confirm they are the site's real declarations"))
    if origin:
        o = origin.strip().lower().split("://")[-1].split("/")[0]
        if not m["site"] or (o != m["site"].lower() and not o.endswith("." + m["site"].lower())):
            f.append(Finding(BLOCK, "INTENT_ORIGIN_MISMATCH", f"request came from '{o}' but the manifest belongs to '{m['site'] or 'no site'}'"))
    if not m["requests_signatures"]:
        f.append(Finding(BLOCK, "INTENT_SIGNATURE_NOT_DECLARED", "this site declares it NEVER requests signatures, yet a signature request was pasted"))
    if not isinstance(typed_data, dict):
        raise ValueError("typed data must be a JSON object")
    rep = security.check_permit(typed_data, spender_allowlist=set(m["spenders"]), now=now,
                                max_deadline_s=m["max_deadline_seconds"] or 3600)
    f += rep.findings
    msg = typed_data.get("message", typed_data)
    spender = None
    if isinstance(msg, dict):
        spender = normalize_address(msg.get("spender")) if msg.get("spender") else None
        if spender is None and isinstance(msg.get("details"), dict):
            spender = None
        amt = _amount(msg)
        if m["requests_signatures"]:
            if spender is None:
                f.append(Finding(WARN, "INTENT_NO_SPENDER", "could not read a spender from the payload; it cannot be matched to the manifest"))
            elif spender not in m["spenders"]:
                f.append(Finding(BLOCK, "INTENT_SPENDER_UNDECLARED", f"spender {spender} is not in the site's declared list"))
            else:
                f.append(Finding("INFO", "INTENT_SPENDER_DECLARED", f"spender {spender} is declared in the manifest"))
        if m["max_amount"] is not None and amt is not None and amt > m["max_amount"]:
            f.append(Finding(BLOCK, "INTENT_AMOUNT_EXCEEDS_DECLARED", f"amount {amt} is above the declared maximum {m['max_amount']}"))
        if m["max_deadline_seconds"]:
            dl = security.parse_int(msg.get("deadline", msg.get("sigDeadline")))
            nw = int(time.time()) if now is None else int(now)
            if dl is not None and dl - nw > m["max_deadline_seconds"]:
                f.append(Finding(BLOCK, "INTENT_DEADLINE_TOO_LONG", f"deadline is {dl - nw}s away; the manifest allows at most {m['max_deadline_seconds']}s"))
    details["spender"] = spender
    return ScanReport("intent_check", _verdict_from(f), f, details)


__all__ = ["check_intent", "normalize_manifest", "VERSION"]
