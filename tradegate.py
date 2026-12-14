"""PTESG v1.7.0 trade gate: a DRY-RUN pre-trade rules check. It can never place, sign or send anything.

Encodes a small wallet's standing pre-trade operating rules (defaults tuned for a 100 USD Arbitrum wallet) as a deterministic,
hard-veto checklist over a proposed trade plan (a JSON file). The only possible outcomes are:
  BLOCKED                  at least one rule failed or could not be verified ("uncertain = do not trade")
  READY_FOR_HUMAN_REVIEW   every rule passed; a human must still approve, and any real trade is out of scope for this tool
There is deliberately no flag, option or code path that executes a trade.
"""
from __future__ import annotations

import copy

import canonical
import labs
from execution import BLOCK, WARN
from security import Finding, ScanReport, _verdict_from, normalize_address, parse_int

VERSION = "1.7.0"
L2_CHAINS = {42161, 10, 8453}
CHAIN_NAMES = {1: "ethereum", 42161: "arbitrum", 8453: "base", 10: "optimism"}

DEFAULT_POLICY = {
    "allowed_chain_ids": [42161],
    "max_budget_usd": 100.0,
    "max_trade_pct_of_equity": 10.0,
    "max_slippage_bps": 50,
    "max_stop_loss_pct": 15.0,
    "max_gas_to_trade_ratio": 0.10,
    "min_liquidity_usd": 100_000.0,
    "max_transfer_tax_pct": 0.0,
    "approval_buffer_pct": 5.0,
    # Uniswap v3 SwapRouter and SwapRouter02 (same addresses on Arbitrum). Confirm against Uniswap's official deployments page.
    "router_allowlist": ["0xE592427A0AEce92De3Edee1F18E0157C05861564", "0x68b3465833fb72A70ecDF485E0e4C7bD8665Fc45"],
    # Permit2 may be an approval spender only when the plan says it is required for the official router.
    "permit2": "0x000000000022D473030F116dDEE9F6B43aC78BA3",
}
UNLIMITED = 2 ** 255
USD = "\x24"


def merge_policy(override: dict | None) -> dict:
    pol = copy.deepcopy(DEFAULT_POLICY)
    if override:
        if not isinstance(override, dict):
            raise ValueError("policy must be a JSON object")
        for k, v in override.items():
            if k not in pol:
                raise ValueError(f"unknown policy key '{k}'")
            pol[k] = v
    return pol


def _num(plan: dict, key: str, f: list, label: str | None = None, minimum: float | None = None):
    v = plan.get(key)
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        f.append(Finding(BLOCK, f"TRADE_UNVERIFIED_{key.upper()}", f"'{key}' is missing or not a number: {label or key} cannot be verified, so do not trade"))
        return None
    if minimum is not None and v < minimum:
        f.append(Finding(BLOCK, f"TRADE_BAD_{key.upper()}", f"'{key}' must be >= {minimum}"))
        return None
    return float(v)


def evaluate_trade_plan(plan: dict, policy: dict | None = None) -> ScanReport:
    if not isinstance(plan, dict):
        raise ValueError("trade plan must be a JSON object")
    pol = merge_policy(policy)
    f: list[Finding] = []
    chain_id = plan.get("chain_id")
    valid_chain = isinstance(chain_id, int) and not isinstance(chain_id, bool)
    chain_name = CHAIN_NAMES.get(chain_id if valid_chain else -1, str(plan.get("chain_name") or "").lower())

    if not valid_chain or chain_id not in pol["allowed_chain_ids"]:
        f.append(Finding(BLOCK, "TRADE_CHAIN_NOT_ALLOWED", f"chain_id {chain_id!r} is not in the allowed list {pol['allowed_chain_ids']}"))

    router = normalize_address(plan.get("router")) if plan.get("router") else None
    routers = {a.lower() for a in pol["router_allowlist"]}
    if router is None:
        f.append(Finding(BLOCK, "TRADE_UNVERIFIED_ROUTER", "no valid router address in the plan: venue cannot be verified"))
    elif router not in routers:
        f.append(Finding(BLOCK, "TRADE_ROUTER_NOT_ALLOWLISTED", f"router {router} is not on the allowlist (official DEX routers only)"))

    amount = _num(plan, "amount_usd", f, "trade size", 0.01)
    equity = _num(plan, "equity_usd", f, "wallet equity", 0)
    if amount is not None and equity is not None:
        base = min(equity, float(pol["max_budget_usd"]))
        cap = base * float(pol["max_trade_pct_of_equity"]) / 100.0
        if amount > cap + 1e-9:
            f.append(Finding(BLOCK, "TRADE_SIZE_OVER_CAP", f"trade {USD}{amount:,.2f} exceeds the cap {USD}{cap:,.2f} ({pol['max_trade_pct_of_equity']}% of {USD}{base:,.2f})"))
        if equity > float(pol["max_budget_usd"]) + 1e-9:
            f.append(Finding(WARN, "TRADE_EQUITY_OVER_BUDGET", f"equity {USD}{equity:,.2f} is above the {USD}{pol['max_budget_usd']:,.0f} budget; the cap uses the budget"))
    if plan.get("adds_to_losing_position") is True:
        f.append(Finding(BLOCK, "TRADE_AVERAGING_DOWN", "the plan adds size to a losing position (no averaging down)"))

    for leg in ("token_in", "token_out"):
        t = plan.get(leg)
        if not isinstance(t, dict) or not t.get("symbol") or not t.get("address"):
            f.append(Finding(BLOCK, f"TRADE_UNVERIFIED_{leg.upper()}", f"{leg} needs a symbol and address so the canonical contract can be verified"))
            continue
        try:
            rep = canonical.check_token_identity(str(t["symbol"]), str(t["address"]), chain_name or "ethereum")
        except ValueError as e:
            f.append(Finding(BLOCK, f"TRADE_BAD_{leg.upper()}", str(e)))
            continue
        for x in rep.findings:
            if x.severity == BLOCK:
                f.append(Finding(BLOCK, x.code, f"{leg}: {x.message}"))
            elif x.severity == WARN or x.code == "TOKEN_UNKNOWN_SYMBOL":
                f.append(Finding(WARN, "TRADE_TOKEN_NOT_CANONICAL", f"{leg}: {x.message}; only audited, liquid, canonical tokens unless the owner named it"))

    liq = _num(plan, "liquidity_usd", f, "pool liquidity", 0)
    if liq is not None and liq < float(pol["min_liquidity_usd"]):
        f.append(Finding(BLOCK, "TRADE_THIN_LIQUIDITY", f"pool liquidity {USD}{liq:,.0f} is below the {USD}{pol['min_liquidity_usd']:,.0f} minimum"))
    if plan.get("sell_test_ok") is not True:
        f.append(Finding(BLOCK, "TRADE_NO_SELL_TEST", "a small test quote must prove the token can be sold back; that is missing or failed (honeypot check inconclusive)"))
    flags = plan.get("token_flags")
    if not isinstance(flags, dict):
        f.append(Finding(BLOCK, "TRADE_UNVERIFIED_TOKEN_FLAGS", "token_flags (hidden_mint, upgradeable_proxy, blacklist_or_pause, fee_switch, transfer_tax_pct) are missing"))
    else:
        for k in ("hidden_mint", "upgradeable_proxy", "blacklist_or_pause", "fee_switch"):
            if flags.get(k) is not False:
                f.append(Finding(BLOCK, f"TRADE_TOKEN_{k.upper()}", f"token flag '{k}' is {flags.get(k)!r}; it must be explicitly false"))
        tax = flags.get("transfer_tax_pct")
        if isinstance(tax, bool) or not isinstance(tax, (int, float)):
            f.append(Finding(BLOCK, "TRADE_UNVERIFIED_TAX", "transfer_tax_pct is missing"))
        elif tax > float(pol["max_transfer_tax_pct"]):
            f.append(Finding(BLOCK, "TRADE_TOKEN_TAX", f"transfer tax {tax}% is above the allowed {pol['max_transfer_tax_pct']}%"))

    q = plan.get("quote")
    if not isinstance(q, dict) or "expected_out" not in q or "min_out" not in q:
        f.append(Finding(BLOCK, "TRADE_UNVERIFIED_QUOTE", "quote.expected_out and quote.min_out are required to bound slippage"))
    else:
        try:
            sg = labs.swap_guard(q["expected_out"], q["min_out"], int(pol["max_slippage_bps"]),
                                 q.get("reserve_in"), q.get("reserve_out"), q.get("amount_in"), q.get("frontrun_in"))
            f += [Finding(x.severity, x.code, x.message) for x in sg.findings if x.severity in (WARN, BLOCK)]
        except ValueError as e:
            f.append(Finding(BLOCK, "TRADE_BAD_QUOTE", str(e)))

    ap = plan.get("approval")
    if ap is None:
        f.append(Finding("INFO", "TRADE_NO_APPROVAL", "the plan includes no token approval (fine for native-coin input)"))
    elif not isinstance(ap, dict):
        f.append(Finding(BLOCK, "TRADE_BAD_APPROVAL", "approval must be an object {spender, amount, exact_amount_needed}"))
    else:
        sp = normalize_address(ap.get("spender")) if ap.get("spender") else None
        amt, need = parse_int(ap.get("amount")), parse_int(ap.get("exact_amount_needed"))
        okspend = {a.lower() for a in pol["router_allowlist"]} | {str(pol["permit2"]).lower()}
        if sp is None or sp not in okspend:
            f.append(Finding(BLOCK, "TRADE_APPROVAL_SPENDER", "approval spender must be an allowlisted router or the official Permit2 contract"))
        if amt is None or need is None or need <= 0:
            f.append(Finding(BLOCK, "TRADE_UNVERIFIED_APPROVAL_AMOUNT", "approval.amount and approval.exact_amount_needed are required"))
        elif amt >= UNLIMITED:
            f.append(Finding(BLOCK, "TRADE_APPROVAL_UNLIMITED", "unlimited allowance requested; approve only the exact amount needed"))
        elif amt * 100 > need * (100 + float(pol["approval_buffer_pct"])):
            f.append(Finding(BLOCK, "TRADE_APPROVAL_NOT_EXACT", f"approval exceeds the exact amount by more than {pol['approval_buffer_pct']}%"))
        if ap.get("revoke_after") is not True:
            f.append(Finding(WARN, "TRADE_NO_REVOKE_PLAN", "no plan to revoke leftover allowance after the trade"))

    sl = _num(plan, "stop_loss_pct", f, "stop-loss", 0.01)
    if sl is not None and sl > float(pol["max_stop_loss_pct"]):
        f.append(Finding(BLOCK, "TRADE_STOP_LOSS_TOO_LOOSE", f"stop-loss {sl}% is looser than the {pol['max_stop_loss_pct']}% maximum"))

    gas = _num(plan, "gas_usd", f, "gas cost", 0)
    if gas is not None and amount:
        ratio = gas / amount
        if ratio > float(pol["max_gas_to_trade_ratio"]):
            f.append(Finding(BLOCK, "TRADE_GAS_UNECONOMIC", f"gas {USD}{gas:,.2f} is {ratio*100:.1f}% of the trade (limit {pol['max_gas_to_trade_ratio']*100:.0f}%)"))
        elif ratio > float(pol["max_gas_to_trade_ratio"]) / 2:
            f.append(Finding(WARN, "TRADE_GAS_HIGH", f"gas {USD}{gas:,.2f} is {ratio*100:.1f}% of the trade"))

    seq = plan.get("sequencer")
    if isinstance(seq, dict):
        try:
            sr = labs.sequencer_guard(seq.get("answer"), seq.get("started_at"), seq.get("now"))
            f += [Finding(x.severity, x.code, x.message) for x in sr.findings if x.severity in (WARN, BLOCK)]
        except ValueError as e:
            f.append(Finding(BLOCK, "TRADE_BAD_SEQUENCER", str(e)))
    elif chain_id in L2_CHAINS:
        f.append(Finding(WARN, "TRADE_SEQUENCER_NOT_CHECKED", "no L2 sequencer-uptime reading supplied; check it (and its grace period) before any real trade"))

    verdict = _verdict_from(f)
    blocked = verdict == BLOCK
    if not [x for x in f if x.severity in (WARN, BLOCK)]:
        f.append(Finding("INFO", "TRADE_RULES_PASSED", "all encoded rules passed (heuristic; not a guarantee of safety or profit)"))
    details = {
        "decision": "BLOCKED" if blocked else "READY_FOR_HUMAN_REVIEW",
        "executes": False,
        "dry_run": True,
        "requires_human_approval": True,
        "human_approval": "NOT_GRANTED",
        "next_step": ("Fix the blocked rules; nothing was sent." if blocked else
                      "A human must review and approve in a separate step. This tool never places, signs or broadcasts a trade; use paper mode to rehearse."),
        "policy": {k: pol[k] for k in ("allowed_chain_ids", "max_budget_usd", "max_trade_pct_of_equity", "max_slippage_bps", "max_stop_loss_pct")},
    }
    return ScanReport("trade_gate", verdict, f, details)


__all__ = ["evaluate_trade_plan", "merge_policy", "DEFAULT_POLICY", "VERSION"]
