"""PTESG v1.7.0 domain-age signal (WARN-only, offline).

Closes the 'fresh, clean-looking decoy domain' gap (A1-5): a static scan cannot know a domain is days old. PTESG will not look
it up for you (it never contacts the scanned domain or a registry). Supply the registration date yourself, e.g. from a WHOIS/RDAP
page you opened, and this adds a WARN-only signal. It can never produce BLOCK and never makes a link look safe.
"""
from __future__ import annotations

from datetime import date, datetime, timezone
from urllib.parse import urlsplit

from execution import WARN
from security import Finding, ScanReport, _verdict_from

VERSION = "1.7.0"
CRYPTO_WORDS = ("airdrop", "claim", "swap", "dex", "wallet", "mint", "token", "stake", "bridge", "defi", "nft", "reward", "connect", "verify")


def domain_age_signal(url: str, age_days: int | None = None, registered: str | None = None, today: str | None = None) -> ScanReport:
    if age_days is None and registered is None:
        raise ValueError("give --age-days or --registered YYYY-MM-DD")
    if registered is not None:
        try:
            reg = date.fromisoformat(registered)
        except ValueError:
            raise ValueError("registered must be YYYY-MM-DD") from None
        now = date.fromisoformat(today) if today else datetime.now(timezone.utc).date()
        age_days = (now - reg).days
    if isinstance(age_days, bool) or not isinstance(age_days, int):
        raise ValueError("age_days must be a whole number")
    if age_days < 0:
        raise ValueError("domain age cannot be negative (check the date)")
    host = (urlsplit(url if "://" in url else "//" + url).hostname or "").lower()
    if not host:
        raise ValueError("could not read a host from the URL")
    crypto = any(w in host or w in (urlsplit(url if "://" in url else "//" + url).path or "").lower() for w in CRYPTO_WORDS)
    f: list[Finding] = []
    if age_days < 30:
        f.append(Finding(WARN, "DOMAIN_VERY_NEW", f"{host} is only {age_days} day(s) old" + ("; new + crypto wording is the usual drainer-site profile" if crypto else "")))
    elif age_days < 90:
        f.append(Finding(WARN if crypto else "INFO", "DOMAIN_NEW", f"{host} is {age_days} days old" + ("; young for a site asking for crypto actions" if crypto else "")))
    else:
        f.append(Finding("INFO", "DOMAIN_AGE_OK", f"{host} is {age_days} days old; age alone proves nothing (old domains get hijacked and sold)"))
    return ScanReport("domain_age", _verdict_from(f), f, {"host": host, "age_days": age_days, "crypto_wording": crypto, "warn_only": True,
                                                         "source": "supplied by you; PTESG did not look it up"})


__all__ = ["domain_age_signal", "VERSION"]
