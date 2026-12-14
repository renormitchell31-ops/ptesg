"""PTESG v1.7.1 signed Risk Cards (HMAC-SHA256) so an edited screenshot or forged card can be told apart (red-team gap A2).

A card signature binds: PTESG version, sha256 of the scanned input, verdict, risk score, finding codes and issue time.
Limits, stated plainly:
  * HMAC is symmetric: only someone with the same secret can verify. The Python standard library has no asymmetric
    signatures, so this suits a team or bot that shares one secret. Public verification still means "re-run PTESG yourself".
  * The key lives in the PTESG_CARD_KEY environment variable or a key file (mode 600). It is never printed and never accepted on a command line.
Signing a card does not sign any transaction and involves no wallet key.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import time

VERSION = "1.7.1"
ENV_KEY = "PTESG_CARD_KEY"
_HEX = re.compile(r"^[0-9a-fA-F]{32,}$")


def _canon(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def input_hash(text: str) -> str:
    return hashlib.sha256(str(text).encode("utf-8")).hexdigest()


def load_key(key_file: str | None = None, environ=None) -> bytes:
    environ = os.environ if environ is None else environ
    raw = None
    if key_file:
        with open(key_file, encoding="utf-8") as fh:
            raw = fh.read().strip()
    else:
        raw = (environ.get(ENV_KEY) or "").strip()
    if not raw:
        raise ValueError(f"no signing key: set {ENV_KEY} or pass --key-file (create one with: guard.py card-key --out FILE)")
    key = bytes.fromhex(raw) if _HEX.fullmatch(raw) and len(raw) % 2 == 0 else raw.encode("utf-8")
    if len(key) < 16:
        raise ValueError("signing key must be at least 16 bytes")
    return key


def generate_key_file(path: str) -> str:
    """Write a fresh random 32-byte key (hex) to a new file with mode 600. Refuses to overwrite. Never prints the key."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(os.urandom(32).hex() + "\n")
    return path


def sign_card(result: dict, key: bytes, input_text: str | None = None, issued_at: int | None = None) -> dict:
    if not isinstance(result, dict) or "verdict" not in result:
        raise ValueError("result must be a PTESG scan result containing 'verdict'")
    basis = input_text if input_text is not None else (result.get("normalized_input") or result.get("target") or "")
    if not basis:
        raise ValueError("cannot sign: the scan result has no input to bind (pass --input)")
    codes = sorted({str(f.get("code")) for f in (result.get("findings") or []) if isinstance(f, dict) and f.get("code")})
    payload = {"product": "PTESG", "version": VERSION, "input_sha256": input_hash(basis), "verdict": str(result["verdict"]),
               "risk_score": result.get("risk_score"), "finding_codes": codes,
               "issued_at": int(time.time()) if issued_at is None else int(issued_at)}
    sig = hmac.new(key, _canon(payload), hashlib.sha256).hexdigest()
    return {"payload": payload, "alg": "HMAC-SHA256", "signature": sig,
            "how_to_check": "Only a card re-verified with the official key, or a scan you re-run yourself on the original input, counts. Screenshots prove nothing."}


def verify_card(card: dict, key: bytes, current_input: str | None = None, max_age_s: int | None = None, now: int | None = None) -> dict:
    reasons: list[str] = []
    if not isinstance(card, dict) or not isinstance(card.get("payload"), dict) or not isinstance(card.get("signature"), str):
        return {"valid": False, "reasons": ["not a PTESG signed card"]}
    if card.get("alg") != "HMAC-SHA256":
        reasons.append("unsupported algorithm")
    expected = hmac.new(key, _canon(card["payload"]), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, card["signature"].lower()):
        reasons.append("signature does not match: the card was edited or signed with a different key")
    if current_input is not None and card["payload"].get("input_sha256") != input_hash(current_input):
        reasons.append("the card is for a different input than the one you are looking at")
    if max_age_s is not None:
        issued = card["payload"].get("issued_at")
        nw = int(time.time()) if now is None else int(now)
        if not isinstance(issued, int) or nw - issued > max_age_s or issued - nw > 300:
            reasons.append("the card is too old (or dated in the future)")
    return {"valid": not reasons, "reasons": reasons or ["signature matches; this card was issued with the shared key"],
            "verdict": card["payload"].get("verdict") if not reasons else None}


__all__ = ["sign_card", "verify_card", "load_key", "generate_key_file", "input_hash", "VERSION", "ENV_KEY"]
