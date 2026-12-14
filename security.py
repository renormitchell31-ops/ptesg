"""Strictly static security scanner (defensive / educational).

Covers EIP-7702 authorizations, EIP-712 Permit / Permit2 payloads, transaction calldata (v1.4), URLs, and local
repo-lure patterns. Nothing here executes, imports, or evaluates scanned content;
files are only opened for reading as bytes/text.
"""
from __future__ import annotations

import ast
import ipaddress
import os
import re
import time
from dataclasses import dataclass, field, asdict
from urllib.parse import urlsplit

from execution import PASS, WARN, BLOCK, worst

UINT256_MAX = 2 ** 256 - 1
UINT160_MAX = 2 ** 160 - 1
ZERO_ADDRESS = "0x" + "0" * 40
DELEGATION_PREFIX = "ef0100"

# Well-known, widely used contracts (lowercase). Anything else is treated as non-allowlisted.
DEFAULT_DELEGATE_ALLOWLIST = {
    # Intentionally small starter list; extend with delegates you have independently verified.
}
DEFAULT_SPENDER_ALLOWLIST = {
    "0x000000000022d473030f116ddee9f6b43ac78ba3",  # Uniswap Permit2 (canonical deployment, same on most chains)
}


@dataclass
class Finding:
    severity: str   # INFO | WARN | BLOCK
    code: str
    message: str
    location: str | None = None


@dataclass
class ScanReport:
    check: str
    verdict: str
    findings: list = field(default_factory=list)
    details: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        d = asdict(self)
        return d


def _verdict_from(findings: list[Finding]) -> str:
    v = PASS
    for f in findings:
        if f.severity in (WARN, BLOCK):
            v = worst(v, f.severity)
    return v


def normalize_address(a) -> str | None:
    if a is None:
        return None
    if isinstance(a, int):
        a = hex(a)
    s = str(a).strip().lower()
    if not s.startswith("0x"):
        s = "0x" + s
    if not re.fullmatch(r"0x[0-9a-f]{40}", s):
        return None
    return s


def parse_int(v) -> int | None:
    """Parse ints given as int, decimal string, or 0x-hex string."""
    if v is None or isinstance(v, bool):
        return None
    if isinstance(v, int):
        return v
    s = str(v).strip()
    try:
        return int(s, 16) if s.lower().startswith("0x") else int(s)
    except ValueError:
        return None


# ---------------------------------------------------------------- EIP-7702
def decode_delegation_code(code: str) -> dict:
    """Decode an account code slot. EIP-7702 delegation designator = 0xef0100 || address(20 bytes)."""
    s = (code or "").strip().lower()
    if s.startswith("0x"):
        s = s[2:]
    if s in ("", "0"):
        return {"delegated": False, "delegate": None, "revoked": True, "note": "empty code: plain EOA (no delegation)"}
    if s.startswith(DELEGATION_PREFIX):
        rest = s[len(DELEGATION_PREFIX):]
        if len(rest) != 40 or not re.fullmatch(r"[0-9a-f]{40}", rest):
            return {"delegated": False, "delegate": None, "revoked": False, "note": "malformed delegation designator length"}
        delegate = "0x" + rest
        if delegate == ZERO_ADDRESS:
            return {"delegated": True, "delegate": delegate, "revoked": True,
                    "note": "delegates to 0x0 (effectively revoked / no-op target)"}
        return {"delegated": True, "delegate": delegate, "revoked": False, "note": "active EIP-7702 delegation"}
    return {"delegated": False, "delegate": None, "revoked": False, "note": "regular contract/other code (not an EIP-7702 designator)"}


def check_eip7702(payload: dict, delegate_allowlist: set[str] | None = None,
                  expected_chain_id: int | None = None) -> ScanReport:
    """Inspect an EIP-7702 authorization (or list) from JSON.

    Accepted shapes:
      {"chainId": 1, "address": "0x..delegate", "nonce": 0, "signer": "0x..", "submitter": "0x.."}
      {"authorizationList": [ {...}, ... ], "submitter": "0x.."}
      {"code": "0xef0100...."}   (current on-chain code slot of an account)
    """
    allow = {a.lower() for a in (delegate_allowlist if delegate_allowlist is not None else DEFAULT_DELEGATE_ALLOWLIST)}
    findings: list[Finding] = []
    details: dict = {}

    if "code" in payload and "authorizationList" not in payload and "address" not in payload:
        dec = decode_delegation_code(payload.get("code", ""))
        details["code_slot"] = dec
        if dec["delegated"] and not dec["revoked"]:
            if dec["delegate"] in allow:
                findings.append(Finding("INFO", "7702_DELEGATED_ALLOWLISTED", f"account delegated to allowlisted {dec['delegate']}"))
            else:
                findings.append(Finding(BLOCK, "7702_DELEGATED_UNKNOWN",
                                        f"account code delegates to non-allowlisted {dec['delegate']}; all calls run that code"))
        else:
            findings.append(Finding("INFO", "7702_NO_ACTIVE_DELEGATION", dec["note"]))
        return ScanReport("eip-7702", _verdict_from(findings), findings, details)

    auths = payload.get("authorizationList")
    if auths is None:
        auths = [payload]
    outer_submitter = normalize_address(payload.get("submitter"))
    details["authorizations"] = []

    for i, auth in enumerate(auths):
        loc = f"authorizationList[{i}]" if "authorizationList" in payload else "authorization"
        chain_id = parse_int(auth.get("chainId", auth.get("chain_id")))
        delegate_raw = auth.get("address", auth.get("delegate"))
        delegate = normalize_address(delegate_raw)
        signer = normalize_address(auth.get("signer", auth.get("authority")))
        submitter = normalize_address(auth.get("submitter")) or outer_submitter
        details["authorizations"].append({"chain_id": chain_id, "delegate": delegate, "signer": signer, "submitter": submitter})

        if chain_id is None:
            findings.append(Finding(BLOCK, "7702_CHAIN_ID_MISSING", "authorization has no chain_id", loc))
        elif chain_id == 0:
            findings.append(Finding(BLOCK, "7702_CHAIN_ID_ZERO",
                                    "chain_id == 0: authorization is valid on EVERY EVM chain (cross-chain replay)", loc))
        elif expected_chain_id is not None and chain_id != expected_chain_id:
            findings.append(Finding(WARN, "7702_CHAIN_ID_MISMATCH",
                                    f"chain_id {chain_id} != expected {expected_chain_id}", loc))

        if delegate is None:
            findings.append(Finding(BLOCK, "7702_DELEGATE_INVALID", f"missing/invalid delegate address {delegate_raw!r}", loc))
        elif delegate == ZERO_ADDRESS:
            findings.append(Finding("INFO", "7702_REVOKE", "delegate is 0x0: this authorization revokes delegation", loc))
        elif delegate not in allow:
            findings.append(Finding(BLOCK, "7702_DELEGATE_NOT_ALLOWLISTED",
                                    f"delegate {delegate} is not allowlisted; delegated code gains full control of the account", loc))
        else:
            findings.append(Finding("INFO", "7702_DELEGATE_ALLOWLISTED", f"delegate {delegate} is allowlisted", loc))

        if signer and submitter and signer != submitter:
            findings.append(Finding(WARN, "7702_SUBMITTER_MISMATCH",
                                    f"submitter {submitter} != signer {signer}: a third party is applying your delegation (sponsorship can be legit, but verify)", loc))
        elif not signer or not submitter:
            findings.append(Finding("INFO", "7702_SIGNER_SUBMITTER_UNKNOWN",
                                    "signer and/or submitter not provided; cannot check submitter == signer", loc))

    return ScanReport("eip-7702", _verdict_from(findings), findings, details)


# ---------------------------------------------------------------- Permit / Permit2
def _domain_of(p: dict) -> dict:
    return p.get("domain") or {}


def check_permit(payload: dict, spender_allowlist: set[str] | None = None, now: int | None = None,
                 max_deadline_s: int = 3600) -> ScanReport:
    """Inspect an EIP-712 Permit (EIP-2612) or Permit2 typed-data payload.

    Accepts full typed data {"domain":..., "primaryType":..., "message":...} or a bare message with "domain".
    """
    allow = {a.lower() for a in (spender_allowlist if spender_allowlist is not None else DEFAULT_SPENDER_ALLOWLIST)}
    now = int(time.time()) if now is None else int(now)
    findings: list[Finding] = []

    domain = _domain_of(payload)
    msg = payload.get("message", payload)
    primary = str(payload.get("primaryType", ""))

    for fld in ("chainId", "verifyingContract"):
        if domain.get(fld) in (None, ""):
            findings.append(Finding(BLOCK, "PERMIT_DOMAIN_FIELD_MISSING",
                                    f"EIP-712 domain missing '{fld}': signature is not bound to a specific chain/contract (replay risk)", "domain"))
    vc = normalize_address(domain.get("verifyingContract")) if domain.get("verifyingContract") else None
    chain_id = parse_int(domain.get("chainId"))
    if domain.get("chainId") not in (None, "") and chain_id == 0:
        findings.append(Finding(BLOCK, "PERMIT_DOMAIN_CHAIN_ZERO", "domain chainId == 0 (not bound to a chain)", "domain"))

    # Permit2 shapes: AllowanceTransfer (details), SignatureTransfer (permitted); batch variants use lists.
    def _is_container(x):
        return isinstance(x, (dict, list))
    is_permit2 = (("Permit2" in primary) or _is_container(msg.get("details")) or _is_container(msg.get("permitted"))
                  or (vc == "0x000000000022d473030f116ddee9f6b43ac78ba3"))
    kind = "Permit2" if is_permit2 else "EIP-2612 Permit"

    # Collect EVERY amount / expiry / deadline that is present. A small nested details.amount must never
    # mask an unlimited top-level value (or a short sigDeadline mask an unlimited top-level deadline).
    entries = []    # (amount, expiration, token, location, unlimited_marker)
    deadlines = []  # (field name, parsed value)
    for key in ("details", "permitted"):
        nested = msg.get(key)
        if not _is_container(nested):
            continue
        items = nested if isinstance(nested, list) else [nested]
        for idx, d in enumerate(items):
            loc = f"{key}[{idx}]"
            if isinstance(d, dict):
                entries.append((parse_int(d.get("amount")), parse_int(d.get("expiration")), d.get("token"), loc, UINT160_MAX))
            else:
                entries.append((None, None, None, loc, UINT160_MAX))
    top_present = ("value" in msg) or ("amount" in msg)
    if top_present:
        entries.append((parse_int(msg.get("value", msg.get("amount"))), None, domain.get("verifyingContract"), "message",
                        UINT160_MAX if is_permit2 else UINT256_MAX))
    if not entries:
        entries.append((None, None, domain.get("verifyingContract"), "message", UINT256_MAX))
    for name in ("deadline", "sigDeadline"):
        if name in msg:
            deadlines.append((name, parse_int(msg.get(name))))
    if not deadlines:
        deadlines.append(("sigDeadline" if is_permit2 else "deadline", None))

    spender_raw = msg.get("spender")
    spender = normalize_address(spender_raw)
    if spender is None:
        findings.append(Finding(BLOCK, "PERMIT_SPENDER_INVALID", f"missing/invalid spender {spender_raw!r}", "message"))
    elif spender not in allow:
        findings.append(Finding(BLOCK, "PERMIT_SPENDER_NOT_ALLOWLISTED",
                                f"spender {spender} is not allowlisted; signing lets it pull your tokens", "message"))
    else:
        findings.append(Finding("INFO", "PERMIT_SPENDER_ALLOWLISTED", f"spender {spender} is allowlisted", "message"))

    for amount, expiration, token, loc, marker in entries:
        if amount is None:
            findings.append(Finding(WARN, "PERMIT_AMOUNT_MISSING", "allowance amount missing/unparseable", loc))
        elif amount >= marker or amount >= UINT256_MAX:
            findings.append(Finding(BLOCK, "PERMIT_UNLIMITED_ALLOWANCE",
                                    f"unlimited allowance ({amount}) — spender can drain the full balance now and in future", loc))
        if expiration is not None:
            if expiration - now > max_deadline_s:
                sev = BLOCK if expiration >= UINT160_MAX - 1 or expiration - now > 30 * 86400 else WARN
                findings.append(Finding(sev, "PERMIT2_FAR_EXPIRATION",
                                        f"allowance expiration is {(expiration - now) / 86400:.1f} days away (> {max_deadline_s}s limit)", loc))

    for name, dl in deadlines:
        if dl is None:
            findings.append(Finding(WARN, "PERMIT_DEADLINE_MISSING", f"{name} missing/unparseable", "message"))
        elif dl < now:
            findings.append(Finding("INFO", "PERMIT_EXPIRED", f"{name} already expired ({now - dl}s ago)", "message"))
        elif dl - now > max_deadline_s:
            findings.append(Finding(WARN, "PERMIT_FAR_DEADLINE",
                                    f"{name} is {(dl - now) / 3600:.1f}h in the future (> {max_deadline_s}s): long-lived signature can be held and used later", "message"))

    details = {"kind": kind, "domain_chain_id": chain_id, "verifying_contract": vc, "spender": spender,
               "entries": [{"amount": a, "expiration": e, "token": t} for a, e, t, _l, _m in entries],
               "deadlines": dict(deadlines)}
    return ScanReport("permit", _verdict_from(findings), findings, details)


# ---------------------------------------------------------------- URLs
SUSPICIOUS_KEYWORDS = [
    "airdrop", "claim", "connect-wallet", "connectwallet", "wallet-connect", "validate-wallet",
    "verify-wallet", "sync-wallet", "wallet-sync", "rectify", "restore-wallet", "seed-phr" "ase",
    "seed" "phrase", "recover-wallet", "kyc-verify", "free-mint", "giveaway", "bonus-claim",
]
SUSPICIOUS_BRANDS = ["metamask", "uniswap", "opensea", "ledger", "trezor", "coinbase", "phantom", "pancakeswap", "kraken", "binance"]
OFFICIAL_DOMAINS = {
    "metamask.io", "uniswap.org", "app.uniswap.org", "opensea.io", "ledger.com", "trezor.io",
    "coinbase.com", "phantom.app", "pancakeswap.finance", "kraken.com", "binance.com",
}
SUSPICIOUS_TLDS = {"zip", "mov", "xyz", "top", "click", "country", "gq", "tk", "ml", "cf", "rest", "icu", "cam", "monster", "fit", "surf", "lol"}


def _registrable(host: str) -> str:
    parts = host.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


# ---------------------------------------------------------------- v1.5.1: request loggers, OOB/collaborators, tunnels, shorteners
# Curated domain lists. A host matches a listed domain only if it IS that domain or is a subdomain of it
# (host == domain or host.endswith("." + domain)). Never substring matching, so look-alikes such as
# "notwebhook.site" or "webhook.site.example.com" do not match. All checks are static: the URL is never fetched.
REQUEST_LOGGER_DOMAINS = {
    "webhook.site": "webhook.site request inspector",
    "requestbin.com": "RequestBin request inspector",
    "requestbin.net": "RequestBin request inspector",
    "pipedream.net": "Pipedream request inspector (e.g. enXXXX.m.pipedream.net)",
    "beeceptor.com": "Beeceptor request inspector",
    "requestcatcher.com": "RequestCatcher request inspector",
    "hookbin.com": "Hookbin request inspector",
    "mockbin.org": "Mockbin request inspector",
    "mockbin.com": "Mockbin request inspector",
    "postb.in": "PostBin request inspector",
    "ptsv2.com": "ptsv2 request inspector",
    "ptsv3.com": "ptsv3 request inspector",
    "webhook.cool": "webhook.cool request inspector",
    "typedwebhook.tools": "TypedWebhook request inspector",
}
OOB_TESTING_DOMAINS = {
    "interact.sh": "interactsh out-of-band testing server",
    "interactsh.com": "interactsh out-of-band testing server",
    "oast.fun": "interactsh OAST domain",
    "oast.pro": "interactsh OAST domain",
    "oast.live": "interactsh OAST domain",
    "oast.site": "interactsh OAST domain",
    "oast.online": "interactsh OAST domain",
    "oast.me": "interactsh OAST domain",
    "burpcollaborator.net": "Burp Collaborator server",
    "oastify.com": "Burp Suite OAST (oastify) server",
    "dnslog.cn": "DNSLog out-of-band callback service",
    "ceye.io": "CeEye out-of-band callback service",
    "canarytokens.com": "Canarytokens tracking token service",
    "canarytokens.org": "Canarytokens tracking token service",
}
IP_GRABBER_DOMAINS = {
    "grabify.link": "Grabify IP logger",
    "iplogger.org": "IPLogger",
    "iplogger.com": "IPLogger",
    "iplogger.ru": "IPLogger",
    "2no.co": "IPLogger short domain (2no.co)",
    "yip.su": "IPLogger short domain (yip.su)",
    "blasze.tk": "IP-grabber short domain (blasze.tk)",
    "ps3cfw.com": "IP-grabber short domain (ps3cfw.com)",
}
TUNNEL_DOMAINS = {
    "ngrok.io": "ngrok tunnel",
    "ngrok-free.app": "ngrok tunnel",
    "ngrok.app": "ngrok tunnel",
    "ngrok.dev": "ngrok tunnel",
    "trycloudflare.com": "Cloudflare quick tunnel",
    "loca.lt": "localtunnel",
    "localtunnel.me": "localtunnel",
    "serveo.net": "serveo tunnel",
    "localhost.run": "localhost.run tunnel",
}
URL_SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "rebrand.ly", "shorturl.at", "ow.ly", "buff.ly",
    "tiny.cc", "rb.gy", "t.ly", "v.gd", "s.id",
}
_UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I)


def _norm_host(host: str) -> str:
    """Lowercase host without trailing root dots (and without IPv6 brackets)."""
    h = (host or "").strip().strip("[]").lower().rstrip(".")
    return h


def host_matches_domain(host: str, domain: str) -> bool:
    """True if host equals domain or is a subdomain of it (label-boundary match, not substring)."""
    h, d = _norm_host(host), _norm_host(domain)
    return bool(h) and bool(d) and (h == d or h.endswith("." + d))


def _match_any(host: str, domains) -> str | None:
    for d in sorted(domains, key=len, reverse=True):
        if host_matches_domain(host, d):
            return d
    return None


def _host_candidates(host: str, idn_decoded: str | None = None) -> list[str]:
    out = [_norm_host(host)]
    if idn_decoded:
        out.append(_norm_host(idn_decoded))
    return [h for h in out if h]


def check_logging_endpoints(host: str, path: str = "", query: str = "", idn_decoded: str | None = None) -> list[Finding]:
    """Static checks for request loggers, OOB/collaborator domains, IP grabbers, tunnels and URL shorteners."""
    findings: list[Finding] = []
    hosts = _host_candidates(host, idn_decoded)

    def first(domains):
        for h in hosts:
            d = _match_any(h, domains)
            if d:
                return d
        return None

    token_note = ""
    if _UUID_RE.search((path or "") + "?" + (query or "")):
        token_note = "; the link carries a unique per-recipient ID (UUID), typical of tracking links handed to one specific target"

    d = first(REQUEST_LOGGER_DOMAINS)
    if d:
        findings.append(Finding(BLOCK, "URL_REQUEST_LOGGER",
                                f"{REQUEST_LOGGER_DOMAINS[d]} ({d}): these services record every request, so opening or fetching this link "
                                f"tells its owner that you (and your IP address) complied{token_note}"))
    d = first(OOB_TESTING_DOMAINS)
    if d:
        findings.append(Finding(BLOCK, "URL_OOB_CALLBACK",
                                f"{OOB_TESTING_DOMAINS[d]} ({d}): out-of-band callback/tracking domain that logs who contacted it, "
                                f"including IP address{token_note}"))
    d = first(IP_GRABBER_DOMAINS)
    if d:
        findings.append(Finding(BLOCK, "URL_IP_GRABBER",
                                f"{IP_GRABBER_DOMAINS[d]} ({d}): IP-grabber link that logs the visitor's IP address, device and location{token_note}"))
    d = first(TUNNEL_DOMAINS)
    if d:
        findings.append(Finding(WARN, "URL_TUNNEL",
                                f"{TUNNEL_DOMAINS[d]} ({d}): temporary tunnel to someone's own machine; can be a legitimate dev link, "
                                "but the operator fully controls and can log the content and visitors"))
    d = first(URL_SHORTENER_DOMAINS)
    if d:
        findings.append(Finding(WARN, "URL_SHORTENER",
                                f"URL shortener ({d}) hides the real destination; the target cannot be checked statically without resolving it"))
    return findings


def scan_url(url: str, _depth: int = 0) -> ScanReport:
    findings: list[Finding] = []
    raw = url.strip()
    import sentinel  # v1.6: lazy import (sentinel imports security)
    danger = sentinel.scheme_findings(raw)
    if danger:  # javascript:/data:/vbscript:/file: URIs are never parsed as hosts
        return ScanReport("url", BLOCK, danger, {"url": raw, "scheme": raw.split(":", 1)[0].strip().lower(), "host": ""})
    candidate = raw if "://" in raw else "http://" + raw
    try:
        parts = urlsplit(candidate)
        host = (parts.hostname or "").lower()
    except ValueError as e:
        return ScanReport("url", BLOCK, [Finding(BLOCK, "URL_PARSE_ERROR", f"cannot parse URL: {e}")], {"url": raw})

    details = {"url": raw, "scheme": parts.scheme, "host": host}
    if not host:
        findings.append(Finding(BLOCK, "URL_NO_HOST", "URL has no host"))
        return ScanReport("url", BLOCK, findings, details)

    if parts.username or parts.password or "@" in parts.netloc:
        findings.append(Finding(BLOCK, "URL_USERINFO", "URL contains userinfo '@' — text before '@' can disguise the real host"))

    is_ip = False
    try:
        ipaddress.ip_address(host.strip("[]"))
        is_ip = True
    except ValueError:
        pass
    if is_ip:
        findings.append(Finding(WARN, "URL_RAW_IP", f"host is a raw IP address ({host}); legitimate dApps use domain names"))

    labels = host.split(".")
    has_xn = any(l.startswith("xn--") for l in labels)
    has_non_ascii = any(ord(ch) > 127 for ch in host)
    if has_xn or has_non_ascii:
        decoded = host
        ascii_form = host
        idna_error = False
        try:
            if has_non_ascii:
                ascii_form = host.encode("idna").decode("ascii")  # raw Unicode host -> its xn-- form
                decoded = host
            else:
                decoded = host.encode("ascii").decode("idna")
        except UnicodeError:
            idna_error = True
        findings.append(Finding(BLOCK, "URL_PUNYCODE",
                                f"punycode/IDN host ({ascii_form if not idna_error else host} -> {decoded}): possible homograph look-alike domain"
                                + (" (not valid IDNA)" if idna_error else "")))
        details["idn_decoded"] = decoded
        details["idn_ascii"] = ascii_form

    if parts.scheme == "http" and "://" in raw:
        findings.append(Finding(WARN, "URL_NO_TLS", "plain http:// (no TLS)"))

    tld = labels[-1] if labels else ""
    if tld in SUSPICIOUS_TLDS and not is_ip:
        findings.append(Finding(WARN, "URL_SUSPICIOUS_TLD", f"TLD .{tld} is frequently abused for phishing"))

    haystack = (host + parts.path + ("?" + parts.query if parts.query else "")).lower()
    hits = [k for k in SUSPICIOUS_KEYWORDS if k in haystack]
    if hits:
        findings.append(Finding(WARN, "URL_LURE_KEYWORDS", f"wallet-lure keywords present: {', '.join(hits)}"))

    reg = _registrable(host)
    if reg not in OFFICIAL_DOMAINS:
        brand_hits = [b for b in SUSPICIOUS_BRANDS if b in host.replace("-", "").replace(".", "")]
        if brand_hits:
            findings.append(Finding(BLOCK, "URL_BRAND_IMPERSONATION",
                                    f"host references brand(s) {', '.join(brand_hits)} but is not an official domain ({reg})"))
    if len(labels) >= 5:
        findings.append(Finding(WARN, "URL_MANY_SUBDOMAINS", f"unusually deep subdomain chain ({len(labels)} labels)"))

    findings.extend(check_logging_endpoints(host, parts.path, parts.query, details.get("idn_decoded")))
    findings.extend(sentinel.url_extra_findings(raw, parts, host, _depth))

    if not findings:
        findings.append(Finding("INFO", "URL_NO_FLAGS", "no static red flags found (not a guarantee of safety)"))
    return ScanReport("url", _verdict_from(findings), findings, details)


# ---------------------------------------------------------------- repo lure
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv"}
TEST_DIR_NAMES = {"test", "tests", "__tests__", "spec", "specs"}
TEST_FILE_RE = re.compile(r"^(test_.*\.py|.*_test\.py|conftest\.py)$", re.I)  # Python test files ONLY
MAX_FILE_BYTES = 2_000_000
LAUNCHER_EXT = {".cmd", ".bat", ".vbs", ".vbe", ".ps1", ".scr", ".hta"}
SUSPICIOUS_BINARIES = {"luajit.exe", "lua51.dll", "autoit3.exe"}
DOC_EXT = {".md", ".markdown", ".rst", ".txt"}

# Pattern hygiene: literals below that would otherwise match their own rule are written with a hex
# escape (e.g. \x65 for "e"), so the scanner source does not trip its own rules. Matching behaviour
# on scanned content is unchanged.
REPO_PATTERNS: list[tuple[str, str, str, re.Pattern]] = [
    (BLOCK, "REPO_DISCORD_WEBHOOK", "Discord webhook URL (common exfiltration channel)",
     re.compile(r"https?://(?:ptb\.|canary\.)?(?:discord(?:app)?\.com)/api/(?:v\d+/)?webhooks/", re.I)),
    (BLOCK, "REPO_TELEGRAM_EXFIL", "Telegram Bot API send endpoint (common exfiltration channel)",
     re.compile(r"https?://api\.telegram\.org/bot\S*/send(?:Message|Document)", re.I)),
    (WARN, "REPO_ENV_READ", "reads a .env file",
     re.compile(r"(?:dot\x65nv|load_dot\x65nv|readFileSync\s*\(\s*['\"][^'\"]*\.\x65nv|open\s*\(\s*['\"][^'\"]*\.\x65nv|Get-Content[^\n]*\.\x65nv|\btype\s+\.\x65nv|\bcat\s+\.\x65nv)", re.I)),
    (WARN, "REPO_KEY_SCRAPE", "references private ke" "ys / seed phra" "ses / keyst" "ores",
     re.compile(r"(private[_\- ]?key|mnem\x6fnic|seed[_\- ]?phrase|keyst\x6fre|wallet\.dat|SECRET_\x4bEY)", re.I)),
    # Outbound POST / upload only. Plain GETs (urlopen on a URL or body-less Request, requests.get,
    # http.get, curl without a body) are intentionally NOT matched. See _outbound_post_hits().
    (WARN, "REPO_OUTBOUND_POST", "outbound HTTP POST / upload call",
     re.compile(
         r"(?:"
         r"\b(?:requests|httpx|session|client)\.post\s*\("
         r"|axios\.post\s*\("
         r"|\.request\s*\(\s*['\"]POST['\"]"
         r"|method\s*[:=]\s*['\"]POST['\"]"
         r"|Invoke-(?:WebRequest|RestMethod)[^\n]*-Method\s+['\"]?Post"
         r"|\bcurl\b[^\n|;&]*(?:\s-X\s*POST|\s--request\s+POST|\s-d\s|\s--data(?:-\w+)?\b|\s-F\s|\s--form\b|\s-T\s|\s--upload-file\b)"
         r")", re.I)),
    (WARN, "REPO_OBFUSCATION", "obfuscated/encoded payload markers (eval/exec of decoded data, long base64)",
     re.compile(r"(eval\s*\(\s*(?:atob|Buffer\.from|base64)|exec\s*\(\s*(?:base64|bytes\.fromhex)|FromBase" "64String|[A-Za-z0-9+/]{200,}={0,2})")),
    (WARN, "REPO_DOWNLOAD_EXEC", "downloads and executes remote content",
     re.compile(r"(curl[^\n|]*\|\s*(?:ba)?sh|wget[^\n|]*\|\s*(?:ba)?sh|iwr[^\n|]*\|\s*iex|Invoke-Expre" "ssion|powers" "hell[^\n]*-enc)", re.I)),
]

LURE_NAME_RE = re.compile(r"(airdrop|claim|free[-_ ]?mint|wallet[-_ ]?(drainer|checker|validator)|mev[-_ ]?bot|"
                          r"sniper[-_ ]?bot|pump[-_ ]?bot|arbitrage[-_ ]?bot|flash[-_ ]?(loan|usdt)|giveaway|whitelist[-_ ]?mint)", re.I)
TEXT_EXT = {".py", ".js", ".mjs", ".cjs", ".ts", ".json", ".txt", ".md", ".cmd", ".bat", ".vbs", ".ps1", ".sh",
            ".yaml", ".yml", ".toml", ".cfg", ".ini", ".env", ".html", ".lua", ""}


def _is_probably_text(data: bytes) -> bool:
    return b"\x00" not in data[:4096]


# --- outbound-POST detection for urllib-style calls -------------------------------------------------
# Plain urlopen(url) / Request(url) / Request(url, None) is a GET. A request BODY (2nd positional arg or
# data=...) or a write-like method= makes it an upload. Python files are analysed with ast.parse (pure
# static analysis, nothing is executed); other files / unparseable Python use a conservative text fallback.
_POST_METHODS = {"POST", "PUT", "PATCH"}
_HTTP_CLIENT_ROOTS = {"requests", "httpx", "session", "client", "sess", "http", "aiohttp", "urllib3", "pool"}
_READONLY_RPC_METHODS = {"eth_call", "eth_getcode", "eth_blocknumber", "eth_chainid", "eth_getbalance",
                         "eth_getstorageat", "eth_getblockbynumber", "eth_gasprice", "net_version"}
_SECRET_NAME_RE = re.compile(r"(env|secret|passw|token|cred|mnem\x6fnic|seed|wallet|keyst\x6fre|priv|loot|stolen|dump|key)", re.I)
_SECRET_CALL_NAMES = {"open", "getenv", "environ", "read", "read_text", "read_bytes", "readlines", "readline",
                      "input", "getpass", "load_dot\x65nv"}
_SCOPE_NODES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)


def _collect_assigns(node) -> dict:
    """name -> [assigned value expressions] for ONE scope (does not descend into nested scopes)."""
    out: dict = {}

    def add(target, value):
        for n in ast.walk(target):
            if isinstance(n, ast.Name):
                out.setdefault(n.id, []).append(value)

    stack = list(ast.iter_child_nodes(node))
    while stack:
        n = stack.pop()
        if isinstance(n, _SCOPE_NODES):
            continue
        if isinstance(n, ast.Assign):
            for t in n.targets:
                add(t, n.value)
        elif isinstance(n, (ast.AnnAssign, ast.AugAssign)) and n.value is not None:
            add(n.target, n.value)
        elif isinstance(n, ast.NamedExpr):
            add(n.target, n.value)
        elif isinstance(n, (ast.For, ast.AsyncFor)):
            add(n.target, n.iter)
        elif isinstance(n, (ast.With, ast.AsyncWith)):
            for item in n.items:
                if item.optional_vars is not None:
                    add(item.optional_vars, item.context_expr)
        stack.extend(ast.iter_child_nodes(n))
    return out


def _lookup(name: str, chain: list) -> list:
    for scope in chain:
        if name in scope:
            return scope[name]
    return []


def _callee_name(func) -> str:
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return ""


def _root_name(func) -> str:
    while isinstance(func, ast.Attribute):
        func = func.value
    return func.id.lower() if isinstance(func, ast.Name) else ""


def _is_const_none(n) -> bool:
    return isinstance(n, ast.Constant) and n.value is None


def _tainted(node, chain: list, seen: set | None = None) -> bool:
    """True if the expression (following local assignments) touches env/secret-looking data or file reads."""
    seen = set() if seen is None else seen
    for n in ast.walk(node):
        if isinstance(n, ast.Name):
            if _SECRET_NAME_RE.search(n.id):
                return True
            if n.id not in seen:
                seen.add(n.id)
                if any(_tainted(v, chain, seen) for v in _lookup(n.id, chain)):
                    return True
        elif isinstance(n, ast.Attribute):
            if n.attr in _SECRET_CALL_NAMES or _SECRET_NAME_RE.search(n.attr):
                return True
        elif isinstance(n, ast.Constant) and isinstance(n.value, str):
            if _SECRET_NAME_RE.search(n.value):
                return True
        elif isinstance(n, ast.Call) and _callee_name(n.func) in _SECRET_CALL_NAMES:
            return True
    return False


RPC_READONLY, RPC_UNRESOLVED, RPC_WRITE = "readonly", "unresolved", "write"


def _combine_rpc(statuses) -> str:
    statuses = list(statuses)
    if not statuses or RPC_WRITE in statuses:
        return RPC_WRITE
    return RPC_UNRESOLVED if RPC_UNRESOLVED in statuses else RPC_READONLY


def _jsonrpc_status(expr, chain: list, depth: int = 0) -> str:
    """Classify a request body. FAIL CLOSED (v1.7.1): only a JSON-RPC dict whose 'method' is a string LITERAL in the
    read-only allowlist (and that carries no secret-looking data) is RPC_READONLY. A literal outside the allowlist,
    secret-looking data, or anything that is not a plain JSON-RPC dict is RPC_WRITE. A method that cannot be resolved
    statically (variable, call, f-string, non-string, **spread that could override it) is RPC_UNRESOLVED."""
    if depth > 6:
        return RPC_WRITE
    e = expr
    while True:
        if isinstance(e, ast.Name):
            vals = _lookup(e.id, chain)
            return _combine_rpc(_jsonrpc_status(v, chain, depth + 1) for v in vals) if vals else RPC_WRITE
        if isinstance(e, ast.Call):
            f = e.func
            if isinstance(f, ast.Attribute) and f.attr == "encode":
                e = f.value
                continue
            if _callee_name(f) in ("dumps", "bytes", "bytearray") and e.args:
                e = e.args[0]
                continue
            return RPC_WRITE
        break
    if not isinstance(e, ast.Dict):
        return RPC_WRITE
    keys = {k.value: v for k, v in zip(e.keys, e.values) if isinstance(k, ast.Constant) and isinstance(k.value, str)}
    if "jsonrpc" not in keys or "method" not in keys:
        return RPC_WRITE
    if _tainted(e, chain):
        return RPC_WRITE
    m = keys["method"]
    spread = any(k is None for k in e.keys)  # {**extra} could override 'method' at runtime
    if isinstance(m, ast.Constant) and isinstance(m.value, str):
        if m.value.lower() not in _READONLY_RPC_METHODS:
            return RPC_WRITE
        return RPC_UNRESOLVED if spread else RPC_READONLY
    return RPC_UNRESOLVED


def _is_readonly_jsonrpc(expr, chain: list, depth: int = 0) -> bool:
    """True only if the body is a read-only JSON-RPC call with a LITERAL allowlisted method and no secret-looking data."""
    return _jsonrpc_status(expr, chain, depth) == RPC_READONLY


def _py_call_post_kind(call: ast.Call, chain: list) -> str | None:
    """None (not a POST), "post", or "unresolved" (JSON-RPC body whose method cannot be proven read-only)."""
    name = _callee_name(call.func)
    if name in ("post", "put", "patch") and isinstance(call.func, ast.Attribute):
        return "post" if _root_name(call.func) in _HTTP_CLIENT_ROOTS else None
    if name not in ("Request", "urlopen"):
        return None
    if name == "Request":
        for kw in call.keywords:
            if kw.arg == "method" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str) \
                    and kw.value.value.upper() in _POST_METHODS:
                return "post"
    unknown = any(isinstance(a, ast.Starred) for a in call.args[:2]) or any(kw.arg is None for kw in call.keywords)
    data = None
    if len(call.args) >= 2 and not isinstance(call.args[1], ast.Starred):
        data = call.args[1]
    else:
        for kw in call.keywords:
            if kw.arg == "data":
                data = kw.value
    if data is None:
        return "post" if unknown else None
    if _is_const_none(data):
        return None
    status = _jsonrpc_status(data, chain)
    if status == RPC_READONLY:
        return None
    return "unresolved" if status == RPC_UNRESOLVED else "post"


def _py_call_is_post(call: ast.Call, chain: list) -> bool:
    return _py_call_post_kind(call, chain) is not None


def _py_post_classify(text: str) -> tuple[list[int], list[int]] | None:
    """(post_lines, unresolved_rpc_lines) via AST; None if the source cannot be parsed."""
    try:
        tree = ast.parse(text)
        posts: list[int] = []
        unresolved: list[int] = []

        def visit(node, chain):
            if isinstance(node, _SCOPE_NODES):
                chain = [_collect_assigns(node)] + chain
            if isinstance(node, ast.Call):
                kind = _py_call_post_kind(node, chain)
                if kind == "post":
                    posts.append(node.lineno)
                elif kind == "unresolved":
                    unresolved.append(node.lineno)
            for c in ast.iter_child_nodes(node):
                visit(c, chain)

        visit(tree, [_collect_assigns(tree)])
        return posts, unresolved
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None


def _py_post_lines(text: str) -> list[int] | None:
    """Line numbers of urllib/requests-style POST calls via AST; None if the source cannot be parsed."""
    r = _py_post_classify(text)
    return None if r is None else sorted(set(r[0]) | set(r[1]))


_URLLIB_CALL_RE = re.compile(r"\b(Request|urlopen)\s*\(")
_KWARG_RE = re.compile(r"^\*{0,2}\s*([A-Za-z_]\w*)\s*=(?!=)")
_WRITE_METHOD_KW_RE = re.compile(r"^method\s*=\s*['\"](?:POST|PUT|PATCH)['\"]$", re.I)
_RPC_ENVISH_RE = re.compile(r"(env|secret|passw|token|cred|mnem\x6fnic|seed|wallet|keyst\x6fre|priv|loot|stolen|key|"
                            r"open\s*\(|getenv|environ|\.read|readFile|readline)", re.I)
_QUOTES = ("'", '"', chr(96))


def _split_call_args(text: str, start: int) -> list[str] | None:
    """Split top-level call arguments starting just after '('. Skips quotes and line comments."""
    depth, quote, cur, args = 0, None, [], []
    i, limit = start, min(len(text), start + 20000)
    while i < limit:
        ch = text[i]
        if quote:
            cur.append(ch)
            if ch == "\\" and i + 1 < limit:
                cur.append(text[i + 1])
                i += 2
                continue
            if ch == quote:
                quote = None
        elif ch in _QUOTES:
            quote = ch
            cur.append(ch)
        elif ch == "#" or (ch == "/" and text[i + 1:i + 2] == "/" and text[i - 1:i] != ":"):
            nl = text.find("\n", i)
            i = limit if nl < 0 else nl
            continue
        elif ch in "([{":
            depth += 1
            cur.append(ch)
        elif ch in ")]}":
            if depth == 0:
                if ch != ")":
                    return None
                args.append("".join(cur).strip())
                return [a for a in args if a]
            depth -= 1
            cur.append(ch)
        elif ch == "," and depth == 0:
            args.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
        i += 1
    return None


def _statement_text(text: str, start: int) -> str:
    """Text from start to the end of the logical line (balanced brackets, comments dropped)."""
    depth, quote, out = 0, None, []
    i, limit = start, min(len(text), start + 5000)
    while i < limit:
        ch = text[i]
        if quote:
            out.append(ch)
            if ch == "\\" and i + 1 < limit:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == quote:
                quote = None
        elif ch in _QUOTES:
            quote = ch
            out.append(ch)
        elif ch == "#":
            nl = text.find("\n", i)
            i = limit if nl < 0 else nl
            continue
        elif ch in "([{":
            depth += 1
            out.append(ch)
        elif ch in ")]}":
            depth -= 1
            out.append(ch)
        elif ch == "\n" and depth <= 0:
            break
        else:
            out.append(ch)
        i += 1
    return "".join(out)


# Method-like tokens: any namespace_method identifier from the common JSON-RPC namespaces. A mere substring such as
# "eth_call" must never exempt a body that ALSO names a write method (eth_sendRawTransaction, personal_sign, wallet_*...).
_RPC_METHOD_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9])(?:eth|net|web3|personal|wallet|debug|txpool|engine|miner|admin|trace|"
                                  r"anvil|hardhat|evm|ots|zks|bor|erigon|parity|shh|clique|tenderly|bundler|flashbots)_"
                                  r"[A-Za-z0-9_]+", re.I)
_RPC_METHOD_KEY_RE = re.compile(r"""(?<![A-Za-z0-9_])["']?method["']?\s*[:=]\s*(?P<v>"[^"\n]*"|'[^'\n]*'|[^\s,)}\]]+)""", re.I)


def _text_jsonrpc_status(expr: str) -> str:
    """Text-fallback twin of _jsonrpc_status (fail closed). Read-only only if: it mentions jsonrpc, carries no secret-looking
    text, has at least one 'method' key, every 'method' value is a string literal in the allowlist, and EVERY method-like
    token anywhere in the argument is in the allowlist (so one write method poisons the whole argument)."""
    cleaned = expr.replace("\\", "")  # un-escape \"method\":\"eth_call\" style JSON strings
    if "jsonrpc" not in cleaned.lower() or _RPC_ENVISH_RE.search(re.sub(r"(?i)jsonrpc", "", cleaned)):
        return RPC_WRITE
    if {t.lower() for t in _RPC_METHOD_TOKEN_RE.findall(cleaned)} - _READONLY_RPC_METHODS:
        return RPC_WRITE
    keys = list(_RPC_METHOD_KEY_RE.finditer(cleaned))
    if not keys:
        return RPC_UNRESOLVED
    status = RPC_READONLY
    for m in keys:
        v = m.group("v")
        if v[:1] in ("'", '"'):
            lit = v[1:-1].lower()
            if lit in _READONLY_RPC_METHODS:
                continue
            if any(c in lit for c in "{%$"):
                status = RPC_UNRESOLVED
                continue
            return RPC_WRITE
        status = RPC_UNRESOLVED  # variable / expression, not a literal
    return status


def _text_is_readonly_jsonrpc(expr: str) -> bool:
    return _text_jsonrpc_status(expr) == RPC_READONLY


def _fallback_body_rpc_status(data_arg: str, text: str) -> str:
    """Judge the body argument ITSELF (or what a bare variable is assigned from) - never nearby text."""
    if re.fullmatch(r"[A-Za-z_]\w*", data_arg):
        bodies = [_statement_text(text, m.end()) for m in
                  re.finditer(r"(?m)^[ \t]*" + re.escape(data_arg) + r"\s*(?::[^=\n]+)?=(?!=)", text)]
        return _combine_rpc(_text_jsonrpc_status(b) for b in bodies)
    return _text_jsonrpc_status(data_arg)


def _fallback_body_is_readonly_rpc(data_arg: str, text: str) -> bool:
    return _fallback_body_rpc_status(data_arg, text) == RPC_READONLY


def _fallback_urllib_classify(text: str, ext: str) -> list[tuple[int, str]]:
    """[(line, kind)] with kind "post" or "unresolved" (JSON-RPC body whose method is not a proven read-only literal)."""
    hits: list[tuple[int, str]] = []
    for m in _URLLIB_CALL_RE.finditer(text):
        before = text[max(0, m.start() - 6):m.start()]
        if before.endswith("def ") or before.endswith("class "):
            continue
        args = _split_call_args(text, m.end())
        if args is None:
            continue
        positional = [a for a in args if not _KWARG_RE.match(a) and not a.startswith("*")]
        kwargs = {}
        for a in args:
            km = _KWARG_RE.match(a)
            if km and not a.startswith("*"):
                kwargs[km.group(1)] = a
        line = text.count("\n", 0, m.start()) + 1
        if m.group(1) == "Request" and any(_WRITE_METHOD_KW_RE.match(a) for a in args):
            hits.append((line, "post"))
            continue
        if any(a.startswith("*") for a in args):
            hits.append((line, "post"))
            continue
        data = positional[1] if len(positional) >= 2 else None
        if data is None and "data" in kwargs:
            data = kwargs["data"].split("=", 1)[1].strip()
        if data is None or data == "None":
            continue
        if data.startswith("{") and ext != ".py":
            continue  # JS-style options object; a write method inside it is caught by the generic pattern
        status = _fallback_body_rpc_status(data, text)
        if status == RPC_READONLY:
            continue
        hits.append((line, "unresolved" if status == RPC_UNRESOLVED else "post"))
    return hits


def _fallback_urllib_hits(text: str, ext: str) -> list[int]:
    return [ln for ln, _ in _fallback_urllib_classify(text, ext)]


def _outbound_post_classify(text: str, ext: str = ".py", is_doc: bool = False) -> tuple[list[int], list[int]]:
    """(post_lines, unresolved_rpc_lines). A line is 'unresolved' only if it has no definite POST indicator."""
    pat = next(p for _, code, _, p in REPO_PATTERNS if code == "REPO_OUTBOUND_POST")
    posts = {text.count("\n", 0, m.start()) + 1 for m in pat.finditer(text)}
    if is_doc:
        return sorted(posts), []  # prose may quote urllib calls; only explicit upload commands count in docs
    unresolved: set[int] = set()
    ast_res = _py_post_classify(text) if ext == ".py" else None
    if ast_res is None:
        for ln, kind in _fallback_urllib_classify(text, ext):
            (posts if kind == "post" else unresolved).add(ln)
    else:
        posts.update(ast_res[0])
        unresolved.update(ast_res[1])
    return sorted(posts), sorted(unresolved - posts)


def _outbound_post_hits(text: str, ext: str = ".py", is_doc: bool = False) -> list[int]:
    """Return line numbers of outbound POST/upload indicators (plain GETs excluded). Includes JSON-RPC POSTs whose
    method is not a proven read-only literal (fail closed); scan_repo reports those under their own finding code."""
    posts, unresolved = _outbound_post_classify(text, ext, is_doc)
    return sorted(set(posts) | set(unresolved))


def _is_test_path(rel: str) -> bool:
    """Python test files only: *.py under a tests/ style directory, or test_*.py / *_test.py / conftest.py.
    Non-Python files (test_loader.js, test_dropper.cmd, ...) are never treated as tests."""
    parts = rel.replace(os.sep, "/").split("/")
    fn = parts[-1]
    if not fn.lower().endswith(".py"):
        return False
    if any(p.lower() in TEST_DIR_NAMES for p in parts[:-1]):
        return True
    return bool(TEST_FILE_RE.match(fn))


def scan_repo(root: str, exclude_tests: bool = False) -> ScanReport:
    findings: list[Finding] = []
    root = os.path.abspath(root)
    if not os.path.isdir(root):
        return ScanReport("repo", BLOCK, [Finding(BLOCK, "REPO_NOT_DIR", f"not a directory: {root}")], {"root": root})

    name = os.path.basename(root.rstrip(os.sep))
    if LURE_NAME_RE.search(name):
        findings.append(Finding(WARN, "REPO_LURE_NAME", f"directory name '{name}' matches common lure-repo naming", name))

    files_scanned = 0
    excluded_tests: list[str] = []
    env_files = []
    oversized: list[str] = []
    file_hits: dict[str, set] = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, root)
            low = fn.lower()
            ext = os.path.splitext(low)[1]
            if exclude_tests and _is_test_path(rel):
                excluded_tests.append(rel)
                continue
            if LURE_NAME_RE.search(low):
                findings.append(Finding(WARN, "REPO_LURE_FILENAME", f"file name matches lure pattern", rel))
            if low in SUSPICIOUS_BINARIES:
                findings.append(Finding(BLOCK, "REPO_BUNDLED_INTERPRETER", f"bundled interpreter/binary '{fn}' (common malware dropper companion)", rel))
            if ext in LAUNCHER_EXT:
                findings.append(Finding(WARN, "REPO_SUSPICIOUS_LAUNCHER", f"Windows launcher script '{fn}'", rel))
            if low == ".env" or low.startswith(".env."):
                env_files.append(rel)
            if os.path.islink(full) or not os.path.isfile(full):
                continue
            try:
                size = os.path.getsize(full)
                if ext not in TEXT_EXT and not low.startswith(".env") and low not in ("readme", "makefile"):
                    continue
                chunks: list[tuple[bytes, int, str]] = []  # (bytes, byte offset, label)
                with open(full, "rb") as fh:  # read-only; memory bounded to 2 * MAX_FILE_BYTES per file
                    if size > MAX_FILE_BYTES:
                        # Never skip silently (v1.7.1): padding a lure past the size cap must not yield PASS.
                        head = fh.read(MAX_FILE_BYTES)
                        fh.seek(size - MAX_FILE_BYTES)
                        tail = fh.read(MAX_FILE_BYTES)
                        oversized.append(rel)
                        findings.append(Finding(
                            WARN, "REPO_FILE_TOO_LARGE_UNSCANNED",
                            f"file is {size} bytes (> {MAX_FILE_BYTES}); only the first and last {MAX_FILE_BYTES} bytes were scanned, "
                            f"the middle {max(0, size - 2 * MAX_FILE_BYTES)} bytes were NOT. Review it manually", rel))
                        chunks.append((head, 0, "head"))
                        chunks.append((tail, size - MAX_FILE_BYTES, "tail"))
                    else:
                        chunks.append((fh.read(), 0, ""))
            except OSError:
                continue
            for data, offset, label in chunks:
                if not _is_probably_text(data):
                    continue
                files_scanned += 1 if label in ("", "head") else 0
                text = data.decode("utf-8", errors="replace")
                is_doc = ext in DOC_EXT or low == "readme"

                def where(line: int, _rel=rel, _off=offset, _label=label) -> str:
                    return f"{_rel}:{line}" if _label != "tail" else f"{_rel}[tail@byte{_off}]:{line}"

                for sev, code, msg, pat in REPO_PATTERNS:
                    if code == "REPO_KEY_SCRAPE" and is_doc:
                        continue  # docs that merely mention wallet credentials are not credential scraping
                    if code == "REPO_OUTBOUND_POST":
                        post_lines, unresolved_lines = _outbound_post_classify(text, ext, is_doc)
                        if post_lines:
                            findings.append(Finding(sev, code, msg, where(post_lines[0])))
                            file_hits.setdefault(rel, set()).add(code)
                        if unresolved_lines:
                            findings.append(Finding(
                                WARN, "REPO_JSONRPC_METHOD_UNRESOLVED",
                                "JSON-RPC POST whose 'method' is not a string literal from the read-only allowlist "
                                "(could be a state-changing call such as eth_sendRawTransaction); not treated as read-only",
                                where(unresolved_lines[0])))
                            file_hits.setdefault(rel, set()).add("REPO_JSONRPC_METHOD_UNRESOLVED")
                        continue
                    m = pat.search(text)
                    if m:
                        line = text.count("\n", 0, m.start()) + 1
                        findings.append(Finding(sev, code, msg, where(line)))
                        file_hits.setdefault(rel, set()).add(code)

    # Correlation: a file that reads secrets/env AND posts outbound or to a webhook = exfiltration pattern.
    for rel, codes in file_hits.items():
        reads = codes & {"REPO_ENV_READ", "REPO_KEY_SCRAPE"}
        sends = codes & {"REPO_OUTBOUND_POST", "REPO_JSONRPC_METHOD_UNRESOLVED", "REPO_DISCORD_WEBHOOK", "REPO_TELEGRAM_EXFIL"}
        if reads and sends:
            findings.append(Finding(BLOCK, "REPO_EXFIL_PATTERN",
                                    f"file reads secrets/env ({', '.join(sorted(reads))}) and sends data out ({', '.join(sorted(sends))})", rel))
    if env_files:
        findings.append(Finding("INFO", "REPO_ENV_PRESENT", f".env file(s) present in repo: {', '.join(env_files)} - never put real keys in a downloaded repo"))
    if excluded_tests:
        findings.append(Finding("INFO", "REPO_TESTS_EXCLUDED", f"--exclude-tests skipped {len(excluded_tests)} test path(s): {', '.join(sorted(excluded_tests))}"))

    if not findings:
        findings.append(Finding("INFO", "REPO_NO_FLAGS", "no static red flags found (not a guarantee of safety)"))
    details = {"root": root, "files_scanned": files_scanned, "exclude_tests": exclude_tests,
               "excluded_tests": sorted(excluded_tests), "oversized_unscanned": sorted(oversized)}
    return ScanReport("repo", _verdict_from(findings), findings, details)


# ---------------------------------------------------------------- calldata (static, v1.4)
# Function selectors (first 4 bytes of keccak256 of the signature). Decoding is purely static: the
# calldata is never sent, simulated or executed.
SEL_APPROVE = "095ea7b3"             # approve(address,uint256)
SEL_INCREASE_ALLOWANCE = "39509351"  # increaseAllowance(address,uint256)
SEL_SET_APPROVAL_FOR_ALL = "a22cb465"  # setApprovalForAll(address,bool)
SEL_TRANSFER = "a9059cbb"            # transfer(address,uint256)
SEL_TRANSFER_FROM = "23b872dd"       # transferFrom(address,address,uint256)
SEL_PERMIT = "d505accf"              # permit(address,address,uint256,uint256,uint8,bytes32,bytes32)
SEL_PERMIT2_APPROVE = "87517c45"     # Permit2 approve(address,address,uint160,uint48)
SEL_MULTICALL = {"ac9650d8", "5ae401dc", "1f0464d1"}  # multicall(bytes[]) variants
# v1.7 additions (A1-9 coverage gap): more approval / permit / transfer selectors
SEL_DECREASE_ALLOWANCE = "a457c2d7"      # decreaseAllowance(address,uint256)
SEL_SAFE_TRANSFER_FROM = {"42842e0e": "safeTransferFrom(address,address,uint256)",
                          "b88d4fde": "safeTransferFrom(address,address,uint256,bytes)"}
SEL_PERMIT2_PERMIT_SINGLE = "2b67b570"   # Permit2 permit(address,PermitSingle,bytes)
SEL_PERMIT2_PERMIT_BATCH = "2a2d80d1"    # Permit2 permit(address,PermitBatch,bytes)
SEL_PERMIT2_TRANSFER_FROM = "36c78516"   # Permit2 transferFrom(address,address,uint160,address)
SEL_PERMIT2_INVALIDATE = "65d9723c"      # Permit2 invalidateNonces(address,address,uint48)
SEL_PERMIT2_LOCKDOWN = "cc53287f"        # Permit2 lockdown((address,address)[])
COVERED_SELECTORS = {
    "0x" + SEL_APPROVE: "approve(address,uint256)",
    "0x" + SEL_INCREASE_ALLOWANCE: "increaseAllowance(address,uint256)",
    "0x" + SEL_DECREASE_ALLOWANCE: "decreaseAllowance(address,uint256)",
    "0x" + SEL_SET_APPROVAL_FOR_ALL: "setApprovalForAll(address,bool)",
    "0x" + SEL_TRANSFER: "transfer(address,uint256)",
    "0x" + SEL_TRANSFER_FROM: "transferFrom(address,address,uint256)",
    "0x" + SEL_PERMIT: "permit(address,address,uint256,uint256,uint8,bytes32,bytes32)",
    "0x" + SEL_PERMIT2_APPROVE: "Permit2.approve(address,address,uint160,uint48)",
    "0x" + SEL_PERMIT2_PERMIT_SINGLE: "Permit2.permit(address,PermitSingle,bytes)",
    "0x" + SEL_PERMIT2_PERMIT_BATCH: "Permit2.permit(address,PermitBatch,bytes)",
    "0x" + SEL_PERMIT2_TRANSFER_FROM: "Permit2.transferFrom(address,address,uint160,address)",
    "0x" + SEL_PERMIT2_INVALIDATE: "Permit2.invalidateNonces(address,address,uint48)",
    "0x" + SEL_PERMIT2_LOCKDOWN: "Permit2.lockdown((address,address)[])",
    **{"0x" + k: v for k, v in SEL_SAFE_TRANSFER_FROM.items()},
    **{"0x" + k: "multicall(bytes[]) (opaque inner calls: WARN)" for k in sorted(SEL_MULTICALL)},
}
MAX_CALLDATA_HEX = 16_384            # 8 KiB of calldata is plenty for the calls decoded here
UNLIMITED_THRESHOLD = 2 ** 255       # treat >= 2^255 (incl. type(uint256).max) as "unlimited"
PERMIT2_UNLIMITED_THRESHOLD = 2 ** 159  # Permit2 amounts are uint160: treat >= 2^159 (incl. near-max values) as "unlimited"
_HEX_RE = re.compile(r"^[0-9a-fA-F]*$")


def _word(data: str, i: int) -> str | None:
    w = data[8 + 64 * i: 8 + 64 * (i + 1)]
    return w if len(w) == 64 else None


def _word_address(w: str) -> tuple[str, bool]:
    """(address, dirty) - dirty means non-zero upper 12 bytes (a malformed / obfuscated argument)."""
    return "0x" + w[24:], w[:24] != "0" * 24


def scan_calldata(calldata: str, to: str | None = None, spender_allowlist: set[str] | None = None) -> ScanReport:
    """Statically decode common token-permission calldata and flag drainer patterns."""
    allow = {a.lower() for a in (spender_allowlist if spender_allowlist is not None else DEFAULT_SPENDER_ALLOWLIST)}
    findings: list[Finding] = []
    raw = (calldata or "").strip()
    details: dict = {"length_bytes": None, "selector": None, "function": None}
    if to:
        t = normalize_address(to)
        if t is None:
            return ScanReport("calldata", BLOCK, [Finding(BLOCK, "CALLDATA_BAD_TO", "target 'to' is not a valid address")], details)
        details["to"] = t
    data = raw[2:] if raw[:2].lower() == "0x" else raw
    if len(data) > MAX_CALLDATA_HEX:
        return ScanReport("calldata", BLOCK, [Finding(BLOCK, "CALLDATA_TOO_LARGE", f"calldata exceeds {MAX_CALLDATA_HEX // 2} bytes")], details)
    if not _HEX_RE.fullmatch(data) or len(data) % 2:
        return ScanReport("calldata", BLOCK, [Finding(BLOCK, "CALLDATA_MALFORMED", "calldata is not an even-length hex string")], details)
    data = data.lower()
    details["length_bytes"] = len(data) // 2
    if not data:
        findings.append(Finding("INFO", "CALLDATA_EMPTY", "empty calldata: plain native-coin transfer (check the recipient and amount)"))
        return ScanReport("calldata", _verdict_from(findings), findings, details)
    if len(data) < 8:
        return ScanReport("calldata", BLOCK, [Finding(BLOCK, "CALLDATA_TRUNCATED", "calldata shorter than a 4-byte selector")], details)
    sel = data[:8]
    details["selector"] = "0x" + sel
    nargs = (len(data) - 8) // 64

    def need(n: int, fn: str) -> bool:
        details["function"] = fn
        if nargs < n:
            findings.append(Finding(BLOCK, "CALLDATA_TRUNCATED", f"{fn} expects {n} ABI words, found {nargs}"))
            return False
        return True

    def addr_arg(i: int, label: str) -> str:
        a, dirty = _word_address(_word(data, i))
        if dirty:
            findings.append(Finding(BLOCK, "CALLDATA_DIRTY_ADDRESS", f"{label} argument has non-zero upper bytes (malformed/obfuscated)"))
        details[label] = a
        return a

    def spender_check(spender: str, unlimited: bool, what: str) -> None:
        if spender == ZERO_ADDRESS:
            findings.append(Finding(WARN, "CALLDATA_ZERO_SPENDER", f"{what} to the zero address"))
            return
        trusted = spender in allow
        if unlimited:
            if trusted:
                findings.append(Finding(WARN, "CALLDATA_UNLIMITED_APPROVAL_ALLOWLISTED",
                                        f"unlimited {what} to allowlisted spender {spender} - prefer an exact amount"))
            else:
                findings.append(Finding(BLOCK, "CALLDATA_UNLIMITED_APPROVAL",
                                        f"UNLIMITED {what} to non-allowlisted spender {spender} (classic wallet-drainer pattern)"))
        elif not trusted:
            findings.append(Finding(WARN, "CALLDATA_SPENDER_NOT_ALLOWLISTED",
                                    f"{what} to non-allowlisted spender {spender}; verify the contract independently"))

    if sel in (SEL_APPROVE, SEL_INCREASE_ALLOWANCE):
        fn = "approve(address,uint256)" if sel == SEL_APPROVE else "increaseAllowance(address,uint256)"
        if need(2, fn):
            spender = addr_arg(0, "spender")
            amount = int(_word(data, 1), 16)
            details["amount"] = str(amount)
            details["unlimited"] = amount >= UNLIMITED_THRESHOLD
            if sel == SEL_APPROVE and amount == 0:
                findings.append(Finding("INFO", "CALLDATA_REVOKE", f"approve(0) revokes the allowance of {spender}"))
            else:
                spender_check(spender, amount >= UNLIMITED_THRESHOLD, "token approval")
    elif sel == SEL_SET_APPROVAL_FOR_ALL:
        if need(2, "setApprovalForAll(address,bool)"):
            operator = addr_arg(0, "operator")
            approved = int(_word(data, 1), 16)
            details["approved"] = bool(approved)
            if approved == 0:
                findings.append(Finding("INFO", "CALLDATA_REVOKE", f"setApprovalForAll(false) revokes operator {operator}"))
            elif operator in allow:
                findings.append(Finding(WARN, "CALLDATA_APPROVAL_FOR_ALL_ALLOWLISTED",
                                        f"setApprovalForAll(true) to allowlisted operator {operator}: grants control of the whole collection"))
            else:
                findings.append(Finding(BLOCK, "CALLDATA_APPROVAL_FOR_ALL",
                                        f"setApprovalForAll(true) to non-allowlisted operator {operator}: can move EVERY NFT in the collection"))
    elif sel == SEL_TRANSFER:
        if need(2, "transfer(address,uint256)"):
            to_addr = addr_arg(0, "recipient")
            details["amount"] = str(int(_word(data, 1), 16))
            if to_addr == ZERO_ADDRESS:
                findings.append(Finding(BLOCK, "CALLDATA_TRANSFER_TO_ZERO", "transfer to the zero address burns the tokens"))
            else:
                findings.append(Finding("INFO", "CALLDATA_TRANSFER", f"token transfer to {to_addr}; confirm the recipient"))
    elif sel == SEL_TRANSFER_FROM:
        if need(3, "transferFrom(address,address,uint256)"):
            src = addr_arg(0, "from")
            dst = addr_arg(1, "recipient")
            details["amount"] = str(int(_word(data, 2), 16))
            findings.append(Finding(WARN, "CALLDATA_TRANSFER_FROM",
                                    f"transferFrom moves tokens from {src} to {dst}; only expected from a contract you trust"))
    elif sel == SEL_PERMIT:
        if need(7, "permit(address,address,uint256,uint256,uint8,bytes32,bytes32)"):
            addr_arg(0, "owner")
            spender = addr_arg(1, "spender")
            value = int(_word(data, 2), 16)
            deadline = int(_word(data, 3), 16)
            details.update({"amount": str(value), "deadline": deadline, "unlimited": value >= UNLIMITED_THRESHOLD})
            spender_check(spender, value >= UNLIMITED_THRESHOLD, "EIP-2612 permit")
            if deadline >= 2 ** 63:
                findings.append(Finding(WARN, "CALLDATA_PERMIT_NO_DEADLINE", "permit deadline is effectively infinite"))
    elif sel == SEL_PERMIT2_APPROVE:
        if need(4, "Permit2.approve(address,address,uint160,uint48)"):
            addr_arg(0, "token")
            spender = addr_arg(1, "spender")
            amount = int(_word(data, 2), 16)
            details.update({"amount": str(amount), "unlimited": amount >= PERMIT2_UNLIMITED_THRESHOLD})
            spender_check(spender, amount >= PERMIT2_UNLIMITED_THRESHOLD, "Permit2 allowance")
    elif sel == SEL_DECREASE_ALLOWANCE:
        if need(2, "decreaseAllowance(address,uint256)"):
            spender = addr_arg(0, "spender")
            details["amount"] = str(int(_word(data, 1), 16))
            findings.append(Finding("INFO", "CALLDATA_ALLOWANCE_DECREASE", f"decreaseAllowance lowers the allowance of {spender} (reduces exposure)"))
    elif sel in SEL_SAFE_TRANSFER_FROM:
        fn = SEL_SAFE_TRANSFER_FROM[sel]
        if need(3, fn):
            src = addr_arg(0, "from")
            dst = addr_arg(1, "recipient")
            details["token_id_or_amount"] = str(int(_word(data, 2), 16))
            findings.append(Finding(WARN, "CALLDATA_TRANSFER_FROM",
                                    f"{fn} moves an NFT/token from {src} to {dst}; only expected from a contract you trust"))
    elif sel == SEL_PERMIT2_PERMIT_SINGLE:
        if need(8, "Permit2.permit(address,PermitSingle,bytes)"):
            addr_arg(0, "owner")
            addr_arg(1, "token")
            amount = int(_word(data, 2), 16)
            expiration = int(_word(data, 3), 16)
            spender = addr_arg(5, "spender")
            details.update({"amount": str(amount), "expiration": expiration, "unlimited": amount >= PERMIT2_UNLIMITED_THRESHOLD})
            spender_check(spender, amount >= PERMIT2_UNLIMITED_THRESHOLD, "Permit2 PermitSingle allowance")
            if expiration >= 2 ** 47:
                findings.append(Finding(WARN, "CALLDATA_PERMIT_NO_DEADLINE", "Permit2 allowance expiration is effectively infinite"))
    elif sel == SEL_PERMIT2_PERMIT_BATCH:
        details["function"] = "Permit2.permit(address,PermitBatch,bytes)"
        findings.append(Finding(WARN, "CALLDATA_PERMIT2_BATCH",
                                "Permit2 PermitBatch grants several token allowances in one signature; decode every entry before signing"))
    elif sel == SEL_PERMIT2_TRANSFER_FROM:
        if need(4, "Permit2.transferFrom(address,address,uint160,address)"):
            src = addr_arg(0, "from")
            dst = addr_arg(1, "recipient")
            details["amount"] = str(int(_word(data, 2), 16))
            findings.append(Finding(WARN, "CALLDATA_TRANSFER_FROM",
                                    f"Permit2 transferFrom pulls tokens from {src} to {dst} using an existing allowance"))
    elif sel in (SEL_PERMIT2_INVALIDATE, SEL_PERMIT2_LOCKDOWN):
        details["function"] = "Permit2.invalidateNonces" if sel == SEL_PERMIT2_INVALIDATE else "Permit2.lockdown"
        findings.append(Finding("INFO", "CALLDATA_REVOKE",
                                "Permit2 allowance revoke/neutralise call (this reduces exposure; a plain ERC-20 revoke does not stop Permit2)"))
    elif sel in SEL_MULTICALL:
        details["function"] = "multicall(...)"
        findings.append(Finding(WARN, "CALLDATA_MULTICALL", "multicall batches several opaque inner calls; decode each before signing"))
    else:
        findings.append(Finding(WARN, "CALLDATA_UNKNOWN_SELECTOR",
                                f"unknown function selector 0x{sel}; cannot verify what this transaction does"))
    if not findings:
        findings.append(Finding("INFO", "CALLDATA_NO_FLAGS", "no static red flags found (not a guarantee of safety)"))
    return ScanReport("calldata", _verdict_from(findings), findings, details)
