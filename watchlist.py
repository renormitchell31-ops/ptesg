"""PTESG v1.7.0 batch scan + local watchlist with change alerts (offline-first, local files only).

Phase 2 tier features (batch scan up to 25 items, saved watchlist, change alerts) built as local tools:
  * batch: scan up to 25 pasted items with the universal scanner;
  * watchlist: a small JSON file (default ~/.ptesg/watchlist.json, mode 600) of items to re-scan;
  * alerts: written to stdout and optionally appended to a local file. Nothing is ever sent to Discord, Telegram, e-mail or anywhere else.
Token items need public data; by default they are NOT fetched (the result says coverage is partial). Use --online to allow
the read-only allowlisted token lookups that universal.py already performs.
"""
from __future__ import annotations

import json
import os
import tempfile
import time

import universal

VERSION = "1.7.0"
MAX_BATCH = 25
MAX_WATCH = 200
DEFAULT_PATH = os.path.join(os.path.expanduser("~"), ".ptesg", "watchlist.json")


def _offline_token_fn(chain, address):
    raise OSError("offline mode: token data not fetched")


def parse_items(text: str, limit: int = MAX_BATCH) -> list[str]:
    seen, out = set(), []
    for line in (text or "").splitlines():
        s = line.strip()
        if not s or s.startswith("#") or s in seen:
            continue
        seen.add(s)
        out.append(s)
    if len(out) > limit:
        raise ValueError(f"too many items ({len(out)}); the limit is {limit}")
    return out


def scan_item(item: str, chain: str = "ethereum", online: bool = False) -> dict:
    try:
        r = universal.universal_scan(item, chain=chain, token_fn=None if online else _offline_token_fn)
    except ValueError as e:
        return {"item": item[:200], "error": str(e), "verdict": "BLOCK", "risk_score": 100, "codes": ["ITEM_INVALID"]}
    return {"item": item[:200], "input_type": r["input_type"], "verdict": r["verdict"], "risk_score": r["risk_score"],
            "codes": sorted({f["code"] for f in r["findings"] if f["severity"] != "INFO"}), "headline": r["headline"]}


def scan_batch(items: list[str], chain: str = "ethereum", online: bool = False) -> dict:
    if not items:
        raise ValueError("no items to scan")
    if len(items) > MAX_BATCH:
        raise ValueError(f"too many items ({len(items)}); the limit is {MAX_BATCH}")
    results = [scan_item(i, chain, online) for i in items]
    counts = {"PASS": 0, "WARN": 0, "BLOCK": 0}
    for r in results:
        counts[r["verdict"]] += 1
    worst = "BLOCK" if counts["BLOCK"] else ("WARN" if counts["WARN"] else "PASS")
    return {"check": "batch", "version": VERSION, "verdict": worst, "counts": counts, "total": len(results), "results": results,
            "online": online, "note": "Each PASS means no static flags only. Not a guarantee of safety."}


# ---------------------------------------------------------------- watchlist
def _load(path: str) -> dict:
    try:
        with open(path, encoding="utf-8") as fh:
            d = json.load(fh)
    except FileNotFoundError:
        return {"version": VERSION, "items": {}}
    if not isinstance(d, dict) or not isinstance(d.get("items"), dict):
        raise ValueError("watchlist file is corrupt")
    return d


def _save(path: str, d: dict) -> None:
    folder = os.path.dirname(os.path.abspath(path))
    os.makedirs(folder, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".wl", dir=folder)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(d, fh, indent=2, sort_keys=True)
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def watch_add(path: str, item: str, chain: str = "ethereum", online: bool = False) -> dict:
    d = _load(path)
    item = item.strip()
    if item in d["items"]:
        return {"added": False, "reason": "already on the watchlist", "count": len(d["items"])}
    if len(d["items"]) >= MAX_WATCH:
        raise ValueError(f"watchlist is full ({MAX_WATCH} items)")
    snap = scan_item(item, chain, online)
    if "error" in snap:
        raise ValueError(snap["error"])
    d["items"][item] = {"chain": chain, "last": {"verdict": snap["verdict"], "codes": snap["codes"], "risk_score": snap["risk_score"]},
                        "added_at": int(time.time()), "checked_at": int(time.time())}
    _save(path, d)
    return {"added": True, "item": item, "verdict": snap["verdict"], "count": len(d["items"])}


def watch_remove(path: str, item: str) -> dict:
    d = _load(path)
    gone = d["items"].pop(item.strip(), None) is not None
    if gone:
        _save(path, d)
    return {"removed": gone, "count": len(d["items"])}


def watch_list(path: str) -> dict:
    d = _load(path)
    return {"check": "watchlist", "count": len(d["items"]),
            "items": [{"item": k, "chain": v["chain"], "last_verdict": v["last"]["verdict"], "last_codes": v["last"]["codes"]} for k, v in sorted(d["items"].items())]}


def watch_check(path: str, online: bool = False, alert_file: str | None = None) -> dict:
    d = _load(path)
    changes, alerts = [], []
    for item, meta in sorted(d["items"].items()):
        now = scan_item(item, meta.get("chain", "ethereum"), online)
        prev = meta["last"]
        new_codes = sorted(set(now["codes"]) - set(prev["codes"]))
        cleared = sorted(set(prev["codes"]) - set(now["codes"]))
        if now["verdict"] != prev["verdict"] or new_codes or cleared:
            ch = {"item": item, "was": prev["verdict"], "now": now["verdict"], "new_flags": new_codes, "cleared_flags": cleared}
            changes.append(ch)
            alerts.append(f"WATCH ALERT {item[:80]}: {prev['verdict']} -> {now['verdict']}" + (f", new flags {','.join(new_codes)}" if new_codes else ""))
        meta["last"] = {"verdict": now["verdict"], "codes": now["codes"], "risk_score": now["risk_score"]}
        meta["checked_at"] = int(time.time())
    _save(path, d)
    if alerts and alert_file:
        with open(alert_file, "a", encoding="utf-8") as fh:
            fh.write("\n".join(alerts) + "\n")
    return {"check": "watch_check", "version": VERSION, "checked": len(d["items"]), "changed": len(changes), "changes": changes, "alerts": alerts,
            "delivery": "local only (stdout and the optional --alert-file); nothing is sent to any chat app", "online": online}


__all__ = ["parse_items", "scan_batch", "scan_item", "watch_add", "watch_remove", "watch_list", "watch_check", "DEFAULT_PATH", "MAX_BATCH"]
