"""PTESG v1.7.0 Labs: pre-trade guards distilled from the crypto-labs modules (offline, deterministic, no network).

Sources of the ideas (see the crypto-labs modules): module 6 (EIP-7702 / Permit2 pre-sign guard), module 7 (pre-trade simulation
divergence, sandwich / TOCTOU, anti-simulation gating, hard-veto deterministic gate), module 8 (L2 sequencer grace period, TWAP
manipulation), module 5 (bridge signature loops) and module 4 (commit-reveal / ZK recipient binding).

Everything here is arithmetic or static text analysis: nothing is sent, simulated on a node, signed or executed.
"""
from __future__ import annotations

import math
import re

from execution import BLOCK, PASS, WARN
from security import Finding, ScanReport, _verdict_from

VERSION = "1.7.0"
MAX_SOURCE_CHARS = 512_000


def _int(v, name: str, minimum: int = 0) -> int:
    if isinstance(v, bool):
        raise ValueError(f"{name} must be a whole number")
    if isinstance(v, str):
        v = v.strip()
        try:
            v = int(v, 0)
        except ValueError:
            raise ValueError(f"{name} must be a whole number") from None
    if isinstance(v, float):
        if not math.isfinite(v) or v != int(v):
            raise ValueError(f"{name} must be a whole number")
        v = int(v)
    if not isinstance(v, int):
        raise ValueError(f"{name} must be a whole number")
    if v < minimum:
        raise ValueError(f"{name} must be >= {minimum}")
    return v


# ---------------------------------------------------------------- module 7: sandwich / TOCTOU swap guard
def sim_swap_cpamm(reserve_in: int, reserve_out: int, amount_in: int, fee_bps: int = 30) -> int:
    """Constant-product AMM output (integer math, same formula as crypto-labs module 7). Pure arithmetic."""
    if reserve_in <= 0 or reserve_out <= 0:
        raise ValueError("reserves must be positive")
    effective_in = amount_in * (10_000 - fee_bps) // 10_000
    return (reserve_out * effective_in) // (reserve_in + effective_in)


def simulate_sandwich(reserve_in: int, reserve_out: int, amount_in: int, frontrun_in: int, min_out: int, fee_bps: int = 30) -> dict:
    """Pure-math model of an attacker front-running the victim swap in the next block (TOCTOU state drift)."""
    expected = sim_swap_cpamm(reserve_in, reserve_out, amount_in, fee_bps)
    fr_out = sim_swap_cpamm(reserve_in, reserve_out, frontrun_in, fee_bps)
    victim_out = sim_swap_cpamm(reserve_in + frontrun_in, reserve_out - fr_out, amount_in, fee_bps)
    reverts = victim_out < min_out
    loss_bps = 0 if expected == 0 else max(0, (expected - victim_out) * 10_000 // expected)
    return {"expected_out": expected, "victim_out_if_front_run": victim_out, "loss_bps_if_front_run": loss_bps,
            "reverts_with_min_out": reverts, "frontrun_in": frontrun_in, "simulation_only": True}


def swap_guard(expected_out, min_out, max_slippage_bps: int = 50, reserve_in=None, reserve_out=None, amount_in=None,
               frontrun_in=None) -> ScanReport:
    """Check a swap's amountOutMin against the quoted output. min_out == 0 or a loose floor invites a sandwich.

    With reserves + amount_in (all optional) a pure-math sandwich simulation is attached to the report.
    """
    exp = _int(expected_out, "expected_out", 1)
    mo = _int(min_out, "min_out", 0)
    cap = _int(max_slippage_bps, "max_slippage_bps", 1)
    f: list[Finding] = []
    details: dict = {"expected_out": exp, "min_out": mo, "max_slippage_bps": cap}
    if mo == 0:
        f.append(Finding(BLOCK, "SWAP_NO_MIN_OUT", "amountOutMin is 0: any front-run / sandwich still fills (the classic MEV drain)"))
        slip = 10_000.0
    else:
        slip = max(0.0, (exp - mo) * 10_000 / exp)
        if mo > exp:
            f.append(Finding(WARN, "SWAP_MIN_ABOVE_QUOTE", "min_out is above the quote; the swap will likely revert (stale quote?)"))
        if slip > cap:
            f.append(Finding(BLOCK, "SWAP_SLIPPAGE_TOO_LOOSE", f"min_out allows {slip:.1f} bps of slippage, above the {cap} bps cap"))
        elif slip > cap / 2:
            f.append(Finding(WARN, "SWAP_SLIPPAGE_LOOSE", f"min_out allows {slip:.1f} bps of slippage (cap {cap} bps)"))
    details["allowed_slippage_bps"] = round(slip, 2)
    if reserve_in is not None and reserve_out is not None and amount_in is not None:
        ri, ro, ai = _int(reserve_in, "reserve_in", 1), _int(reserve_out, "reserve_out", 1), _int(amount_in, "amount_in", 1)
        fr = _int(frontrun_in, "frontrun_in", 1) if frontrun_in is not None else ai * 4
        sim = simulate_sandwich(ri, ro, ai, fr, mo)
        details["sandwich_simulation"] = sim
        if not sim["reverts_with_min_out"] and sim["loss_bps_if_front_run"] >= 100:
            sev = BLOCK if sim["loss_bps_if_front_run"] >= 1000 else WARN
            f.append(Finding(sev, "SWAP_SANDWICH_WINDOW",
                             f"a front-run of {fr} in would cost this swap {sim['loss_bps_if_front_run']} bps and your min_out would NOT stop it"))
        elif sim["reverts_with_min_out"]:
            f.append(Finding("INFO", "SWAP_MIN_OUT_PROTECTS", "in the simulated front-run the swap reverts instead of filling at a loss"))
    if not f:
        f.append(Finding("INFO", "SWAP_GUARD_OK", f"min_out is within {cap} bps of the quote (not a guarantee against MEV)"))
    return ScanReport("swap_guard", _verdict_from(f), f, details)


# ---------------------------------------------------------------- module 7: deterministic-first hard veto
def hard_veto(hard_failures, anomaly_score: float = 0.0, threshold: float = 0.65, benign_scores=None) -> ScanReport:
    """Hard invariants veto first; an AI/anomaly score is only a second gate and is NEVER averaged with them.

    Also reports what a naive averaged risk score would have decided, to show the false negative it hides.
    """
    hf = [str(x) for x in (hard_failures or []) if str(x).strip()]
    try:
        score = float(anomaly_score)
        thr = float(threshold)
    except (TypeError, ValueError):
        raise ValueError("anomaly_score and threshold must be numbers") from None
    if not (math.isfinite(score) and math.isfinite(thr)) or not (0 <= score <= 1) or not (0 < thr <= 1):
        raise ValueError("anomaly_score must be in [0,1] and threshold in (0,1]")
    benign = [float(x) for x in (benign_scores or [])]
    avg = (sum([1.0 if hf else 0.0] + benign) / (1 + len(benign))) if (hf or benign) else score
    naive = "BLOCK" if avg >= thr else "ALLOW"
    f: list[Finding] = []
    if hf:
        decision = "BLOCK_HARD_VETO"
        f.append(Finding(BLOCK, "VETO_HARD_INVARIANT", "hard invariant failed: " + ", ".join(hf[:10]) + " (not averaged away by other metrics)"))
    elif score >= thr:
        decision = "BLOCK_ANOMALY"
        f.append(Finding(BLOCK, "VETO_ANOMALY_SCORE", f"anomaly score {score:.2f} >= threshold {thr:.2f} with all hard invariants clean"))
    else:
        decision = "ALLOW"
        f.append(Finding("INFO", "VETO_CLEAN", "no hard invariant failed and the anomaly score is under the threshold (not a guarantee of safety)"))
    if decision != "ALLOW" and naive == "ALLOW":
        f.append(Finding(WARN, "VETO_NAIVE_AVERAGE_WOULD_PASS",
                         f"a naive averaged score ({avg:.2f}) would have ALLOWED this: averaging dilutes hard failures"))
    return ScanReport("hard_veto", _verdict_from(f), f, {"decision": decision, "naive_average": round(avg, 4), "naive_decision": naive,
                                                         "hard_failures": hf, "anomaly_score": score, "threshold": thr})


# ---------------------------------------------------------------- module 8: L2 sequencer guard + TWAP manipulation
def sequencer_guard(answer, started_at, now, grace_s: int = 3600) -> ScanReport:
    """Chainlink L2 sequencer-uptime feed semantics: answer 0 = up, 1 = down; wait a grace period after recovery."""
    ans = _int(answer, "answer", 0)
    st = _int(started_at, "started_at", 0)
    nw = _int(now, "now", 0)
    grace = _int(grace_s, "grace_s", 0)
    f: list[Finding] = []
    age = nw - st
    if ans not in (0, 1):
        f.append(Finding(BLOCK, "SEQ_BAD_ANSWER", "sequencer feed answer must be 0 (up) or 1 (down)"))
    elif ans == 1:
        f.append(Finding(BLOCK, "SEQ_DOWN", "L2 sequencer is reported DOWN: oracle prices may be stale or manipulable; do not trade"))
    if ans == 0:
        if st == 0:
            f.append(Finding(WARN, "SEQ_NO_START_TIME", "sequencer startedAt is 0 (invalid round); treat the feed as unusable"))
        elif age < 0:
            f.append(Finding(BLOCK, "SEQ_FUTURE_START", "sequencer startedAt is in the future"))
        elif age < grace:
            f.append(Finding(BLOCK, "SEQ_GRACE_PERIOD", f"sequencer came back only {age}s ago (< {grace}s grace period): wait before trusting prices"))
    if not f:
        f.append(Finding("INFO", "SEQ_OK", f"sequencer up for {age}s (grace {grace}s)"))
    return ScanReport("sequencer_guard", _verdict_from(f), f, {"answer": ans, "started_at": st, "now": nw, "seconds_up": age, "grace_s": grace})


def twap_shift_pct(window_blocks: int, manipulated_blocks: int, base_price: float, manipulated_price: float) -> float:
    """Percent move of a plain block-averaged TWAP when the attacker controls the last N blocks of the window."""
    if window_blocks < 1 or not (0 <= manipulated_blocks <= window_blocks) or base_price <= 0:
        raise ValueError("need window_blocks >= 1, 0 <= manipulated_blocks <= window_blocks and base_price > 0")
    twap = ((window_blocks - manipulated_blocks) * base_price + manipulated_blocks * manipulated_price) / window_blocks
    return (twap - base_price) / base_price * 100.0


def twap_guard(window_blocks, manipulated_blocks: int = 0, base_price=None, manipulated_price=None, min_window: int = 10) -> ScanReport:
    """Judge a TWAP oracle window. Short windows are cheap to skew over several blocks (module 8)."""
    w = _int(window_blocks, "window_blocks", 1)
    m = _int(manipulated_blocks, "manipulated_blocks", 0)
    f: list[Finding] = []
    details: dict = {"window_blocks": w, "manipulated_blocks": m, "min_window": min_window}
    if w == 1:
        f.append(Finding(BLOCK, "TWAP_SPOT_ONLY", "a 1-block 'TWAP' is a spot price: one flash-loan transaction can move it"))
    elif w < 4:
        f.append(Finding(BLOCK, "TWAP_WINDOW_TOO_SHORT", f"window of {w} blocks can be skewed by controlling a few consecutive blocks"))
    elif w < min_window:
        f.append(Finding(WARN, "TWAP_WINDOW_SHORT", f"window of {w} blocks is shorter than the recommended {min_window}"))
    if m > w:
        raise ValueError("manipulated_blocks cannot exceed window_blocks")
    if base_price is not None and manipulated_price is not None:
        shift = twap_shift_pct(w, m, float(base_price), float(manipulated_price))
        details["twap_shift_pct"] = round(shift, 2)
        if abs(shift) >= 20:
            f.append(Finding(BLOCK, "TWAP_SKEWABLE", f"controlling {m} of {w} blocks moves the TWAP {shift:+.1f}%"))
        elif abs(shift) >= 5:
            f.append(Finding(WARN, "TWAP_SKEW_NOTICEABLE", f"controlling {m} of {w} blocks moves the TWAP {shift:+.1f}%"))
        else:
            f.append(Finding("INFO", "TWAP_SKEW_SMALL", f"controlling {m} of {w} blocks moves the TWAP only {shift:+.1f}%"))
    if not f:
        f.append(Finding("INFO", "TWAP_WINDOW_OK", f"window of {w} blocks (provide prices to quantify manipulation)"))
    return ScanReport("twap_guard", _verdict_from(f), f, details)


# ---------------------------------------------------------------- modules 4-7: static Solidity lint
_COMMENT_RE = re.compile(r"//[^\n]*|/\*.*?\*/", re.S)


def _strip_comments(src: str) -> str:
    # keep newlines so reported line numbers stay right
    return _COMMENT_RE.sub(lambda m: re.sub(r"[^\n]", " ", m.group(0)), src)


def _line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


_RULES = [
    ("SOL_ENV_GATED_COINBASE", BLOCK, re.compile(r"\b(?:if|require|assert)\s*\([^;{]*\bblock\.coinbase\b"),
     "behaviour depends on block.coinbase (anti-simulation trap: looks benign in eth_call where coinbase is 0x0, drains on a real validator)"),
    ("SOL_ENV_GATED_BRANCH", WARN, re.compile(r"\bif\s*\([^;{]*\b(?:block\.basefee|block\.prevrandao|block\.difficulty|tx\.gasprice|gasleft\s*\()"),
     "branches on execution-environment values that differ between simulation and live execution"),
    ("SOL_TX_ORIGIN_AUTH", BLOCK, re.compile(r"\b(?:require|if|assert)\s*\([^;{]*\btx\.origin\s*(?:==|!=)"),
     "authorisation via tx.origin can be abused by any contract the owner interacts with"),
    ("SOL_DELEGATECALL", WARN, re.compile(r"\.delegatecall\s*\("), "delegatecall runs foreign code with this contract's storage; confirm the target is fixed and trusted"),
    ("SOL_SELFDESTRUCT", WARN, re.compile(r"\bselfdestruct\s*\("), "selfdestruct present"),
    ("SOL_SPOT_RESERVES_PRICE", WARN, re.compile(r"\bgetReserves\s*\("), "price read from AMM reserves is flash-loan manipulable; use a TWAP or oracle with a long window"),
    ("SOL_UNLIMITED_APPROVE", WARN, re.compile(r"\bapprove\s*\([^;]*type\s*\(\s*uint256\s*\)\s*\.max"), "unlimited token approval inside the contract"),
    ("SOL_MIN_OUT_ZERO", BLOCK, re.compile(r"\bamountOutMin(?:imum)?\s*[:=]\s*0\b"), "amountOutMinimum set to 0 (sandwichable swap)"),
]


def lint_contract(source: str) -> ScanReport:
    """Static pattern lint for Solidity text. Heuristic: a PASS is not an audit."""
    if not isinstance(source, str) or not source.strip():
        raise ValueError("source is empty")
    if len(source) > MAX_SOURCE_CHARS:
        raise ValueError(f"source exceeds {MAX_SOURCE_CHARS} characters")
    src = _strip_comments(source)
    f: list[Finding] = []
    for code, sev, rx, msg in _RULES:
        m = rx.search(src)
        if m:
            f.append(Finding(sev, code, msg, f"line {_line_of(src, m.start())}"))
    has_ecrecover = re.search(r"\becrecover\s*\(|\bECDSA\.recover\s*\(|\.recover\s*\(", src) is not None
    if re.search(r"\becrecover\s*\(", src) and not re.search(r"(?:!=|==)\s*address\s*\(\s*0\s*\)|address\s*\(\s*0\s*\)\s*(?:!=|==)", src):
        m = re.search(r"\becrecover\s*\(", src)
        f.append(Finding(BLOCK, "SOL_ECRECOVER_ZERO_UNCHECKED", "raw ecrecover result is never compared with address(0): an invalid signature recovers to 0x0",
                         f"line {_line_of(src, m.start())}"))
    if has_ecrecover:
        loop = re.search(r"\bfor\s*\([^)]*\)\s*\{[^}]*(?:ecrecover|recover)\s*\(", src, re.S)
        ordered = re.search(r"\b(\w+)\s*>\s*(?:last\w*|prev\w*|previous\w*)\b", src) or re.search(r"\b(?:last\w*|prev\w*|previous\w*)\s*<\s*\w+", src)
        if loop and not ordered:
            f.append(Finding(BLOCK, "SOL_SIG_LOOP_NO_ORDERING",
                             "signature loop never enforces strictly increasing signers: one validator key can be counted several times (bridge drain pattern)",
                             f"line {_line_of(src, loop.start())}"))
        if not re.search(r"block\.chainid|chainid\s*\(|DOMAIN_SEPARATOR|address\s*\(\s*this\s*\)", src):
            f.append(Finding(WARN, "SOL_SIG_NO_DOMAIN_SEPARATION", "signed digest has no chainId / contract binding: signatures can replay across chains or contracts"))
        if not re.search(r"\bnonce\w*\b", src, re.I):
            f.append(Finding(WARN, "SOL_SIG_NO_NONCE", "no nonce found next to signature verification: signatures may be replayable"))
    if re.search(r"\bfunction\s+commit\w*\s*\(", src) and re.search(r"\bfunction\s+reveal\w*\s*\(", src):
        if not re.search(r"\bsalt\b", src, re.I):
            f.append(Finding(WARN, "SOL_COMMIT_NO_SALT", "commit-reveal without a salt: small value spaces can be brute-forced before the reveal"))
        if not re.search(r"keccak256\s*\([^;]*msg\.sender", src):
            f.append(Finding(WARN, "SOL_COMMIT_NOT_SENDER_BOUND", "commitment hash does not include msg.sender: a watcher can replay your reveal"))
    m = re.search(r"\bfunction\s+(?:initialize|init)\w*\s*\([^)]*\)\s*([^{;]*)\{", src)
    if m and not re.search(r"initializer|onlyOwner|onlyRole|auth|reinitializer", m.group(1)):
        f.append(Finding(WARN, "SOL_UNPROTECTED_INITIALIZE", "initialize() has no initializer/auth modifier: anyone may take ownership", f"line {_line_of(src, m.start())}"))
    if re.search(r"\blatestRoundData\s*\(", src):
        if not re.search(r"updatedAt|answeredInRound", src):
            f.append(Finding(WARN, "SOL_ORACLE_NO_STALENESS", "latestRoundData() used without checking updatedAt / answeredInRound (stale price risk)"))
        if not re.search(r"\b(?:answer|price)\s*(?:<=|<|>)\s*0|\bint256\s*\(\s*0\s*\)|require\s*\(\s*(?:answer|price)\s*>", src):
            f.append(Finding(WARN, "SOL_ORACLE_NO_SANITY", "latestRoundData() answer is not checked to be positive"))
    if not f:
        f.append(Finding("INFO", "SOL_NO_FLAGS", "no static red flags found (this lint is heuristic and is not an audit)"))
    return ScanReport("contract_lint", _verdict_from(f), f, {"chars": len(source), "lines": source.count("\n") + 1})


__all__ = ["swap_guard", "simulate_sandwich", "sim_swap_cpamm", "hard_veto", "sequencer_guard", "twap_guard", "twap_shift_pct",
           "lint_contract", "VERSION", "PASS"]
