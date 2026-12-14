"""PTESG v1.7.0 Autopsy Storyboard: turn a scan result into an ordered, narrated beat list (offline, text/JSON only).

Concept 2 of the PTESG promo set. This module only
produces the storyboard (beats, on-screen text, narration, timing). It renders no audio or video and posts nothing.
"""
from __future__ import annotations

VERSION = "1.7.0"
MAX_BEATS = 8
SEC_PER_BEAT = 5
_ORDER = {"BLOCK": 0, "WARN": 1, "INFO": 2}
_OPENER = {"BLOCK": "Stop.", "WARN": "Careful.", "INFO": "Note."}
_ICON = {"BLOCK": "RED FLAG", "WARN": "WARNING", "INFO": "INFO"}


def _clip(s, n: int) -> str:
    s = " ".join(str(s or "").split())
    return s if len(s) <= n else s[: n - 3] + "..."


def build_storyboard(report: dict, title: str | None = None) -> dict:
    if not isinstance(report, dict):
        raise ValueError("report must be a JSON object (a PTESG scan result)")
    raw = report.get("findings")
    if not isinstance(raw, list):
        raise ValueError("report has no 'findings' list; pass the JSON output of a PTESG scan")
    verdict = str(report.get("verdict") or report.get("decision") or "UNKNOWN").upper()
    items = []
    for f in raw:
        if isinstance(f, dict):
            items.append({"severity": str(f.get("severity", "INFO")).upper(), "code": _clip(f.get("code"), 64),
                          "message": _clip(f.get("message"), 240)})
    items.sort(key=lambda x: _ORDER.get(x["severity"], 3))
    shown = [i for i in items if i["severity"] != "INFO"] or items
    beats = [{"beat": 1, "kind": "hook", "seconds": SEC_PER_BEAT, "on_screen": _clip(title or "Check before you sign", 60),
              "narration": "Here is what a PTESG scan found, one flag at a time."}]
    for i in shown[: MAX_BEATS - 2]:
        beats.append({"beat": len(beats) + 1, "kind": "finding", "severity": i["severity"], "code": i["code"], "seconds": SEC_PER_BEAT,
                      "on_screen": f"{_ICON.get(i['severity'], 'INFO')}: {i['code']}", "narration": f"{_OPENER.get(i['severity'], 'Note.')} {i['message']}"})
    hidden = max(0, len(shown) - (MAX_BEATS - 2))
    closing = {"PASS": "No static red flags, which is not a guarantee. Verify independently.",
               "WARN": "Warnings found. Slow down and verify before you click or sign.",
               "BLOCK": "Blocked. Do not click, connect or sign."}.get(verdict, "Verify before you act.")
    beats.append({"beat": len(beats) + 1, "kind": "verdict", "severity": verdict, "code": "VERDICT", "seconds": SEC_PER_BEAT,
                  "on_screen": f"VERDICT: {verdict}", "narration": f"Verdict: {verdict}. {closing}"})
    return {"check": "storyboard", "version": VERSION, "verdict": verdict, "total_seconds": SEC_PER_BEAT * len(beats), "beats": beats,
            "omitted_findings": hidden, "renders_media": False,
            "note": "Storyboard text only. No audio/video is generated and nothing is published by PTESG."}


def to_text(sb: dict) -> str:
    lines = [f"AUTOPSY STORYBOARD  verdict {sb['verdict']}  ~{sb['total_seconds']}s  ({len(sb['beats'])} beats)"]
    for b in sb["beats"]:
        lines.append(f"  [{b['beat']}] {b['on_screen']}")
        lines.append(f"      say: {b['narration']}")
    if sb.get("omitted_findings"):
        lines.append(f"  ({sb['omitted_findings']} further finding(s) not shown)")
    lines.append("  " + sb["note"])
    return "\n".join(lines)


__all__ = ["build_storyboard", "to_text", "VERSION"]
