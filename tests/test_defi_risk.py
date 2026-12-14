"""Offline tests for PTESG v1.4/v1.5 defi_risk (token/pool risk). Zero network: every fetch is mocked or fixture-based."""
import io
import json
import os
import socket
import sys
import tempfile
import unittest
import urllib.error
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import defi_risk  # noqa: E402
import guard  # noqa: E402

NOW = 1_765_000_000.0
TOKEN = "0x1f9840a85d5aF5bf1D1762F925BDADdC4201F984"
WETH = "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2"
SOL_MINT = "JUPyiwrYJFskUPiHa7hkeR8VUtAeFoSYbKedZNsDvCN"
DEAD = "0x000000000000000000000000000000000000dEaD"


def pair(liq=500_000.0, chain="ethereum", base=TOKEN, quote=WETH, age_h=24 * 400, chg=1.5, fdv=10_000_000.0,
         vol=250_000.0, price="1.23", dex="uniswap", addr="0x" + "aa" * 20):
    return {"chainId": chain, "dexId": dex, "labels": ["v3"], "pairAddress": addr,
            "url": "https://dexscreener.com/ethereum/" + addr.lower(),
            "baseToken": {"address": base, "name": "Token", "symbol": "TKN"},
            "quoteToken": {"address": quote, "name": "Wrapped Ether", "symbol": "WETH"},
            "priceUsd": price, "volume": {"h24": vol}, "priceChange": {"h24": chg},
            "liquidity": {"usd": liq}, "fdv": fdv, "marketCap": fdv * 0.8,
            "pairCreatedAt": int((NOW - age_h * 3600) * 1000)}


def dex(*pairs):
    return {"schemaVersion": "1.0.0", "pairs": list(pairs)}


def holders(*pcts, dead_pct=None):
    out = [{"address": "0x" + ("%040x" % (i + 1)), "tag": "", "percent": str(p / 100.0), "is_locked": 0}
           for i, p in enumerate(pcts)]
    if dead_pct is not None:
        out.insert(0, {"address": DEAD, "tag": "", "percent": str(dead_pct / 100.0), "is_locked": 1})
    return out


def gp_record(**over):
    rec = {"is_open_source": "1", "is_honeypot": "0", "buy_tax": "0", "sell_tax": "0", "is_proxy": "0",
           "is_mintable": "0", "hidden_owner": "0", "can_take_back_ownership": "0", "cannot_sell_all": "0",
           "cannot_buy": "0", "selfdestruct": "0", "transfer_pausable": "0", "is_blacklisted": "0",
           "slippage_modifiable": "0", "token_name": "Token", "token_symbol": "TKN", "holder_count": "1234",
           "holders": holders(10, 5, 3), "lp_holders": [{"address": DEAD, "percent": "0.6", "is_locked": 1},
                                                        {"address": "0x" + "bb" * 20, "percent": "0.4", "is_locked": 0}],
           "owner_address": "0x" + "00" * 20, "trust_list": "0"}
    rec.update(over)
    return rec


def gp(addr=TOKEN, **over):
    return {"code": 1, "message": "OK", "result": {addr.lower(): gp_record(**over)}}


def codes(report):
    return {f["code"] for f in report.findings}


def ev(dex_payload=None, gp_payload=None, chain="ethereum", address=TOKEN):
    return defi_risk.evaluate(chain, address, dex_payload, gp_payload, now=NOW)


def no_network(*a, **k):
    raise AssertionError("network access attempted in an offline test")


class TestValidation(unittest.TestCase):
    def test_supported_chains_exact(self):
        self.assertEqual(set(defi_risk.CHAINS), {"ethereum", "base", "arbitrum", "optimism", "polygon", "bsc",
                                                 "avalanche", "solana"})
        self.assertEqual(defi_risk.validate_chain(" Ethereum "), "ethereum")
        for bad in ("eth", "fantom", "", "ethereum;rm", None, 1):
            with self.assertRaises(ValueError):
                defi_risk.validate_chain(bad)

    def test_evm_address_regex(self):
        self.assertEqual(defi_risk.validate_address(TOKEN, "base"), TOKEN)
        for bad in (TOKEN[:-1], TOKEN + "0", "1f9840a85d5aF5bf1D1762F925BDADdC4201F984a1",
                    "0x1f9840a85d5aF5bf1D1762F925BDADdC4201F98g", "0x" + "1" * 40 + "\n", SOL_MINT,
                    "https://evil.example/0x" + "1" * 40, None, 123):
            with self.assertRaises(ValueError, msg=repr(bad)):
                defi_risk.validate_address(bad, "ethereum")

    def test_solana_address_regex(self):
        self.assertEqual(defi_risk.validate_address(SOL_MINT, "solana"), SOL_MINT)
        for bad in (TOKEN, "0" * 32, "O" * 32, "I" * 32, "l" * 32, "1" * 31, "1" * 45, SOL_MINT + "/x", "../../etc"):
            with self.assertRaises(ValueError, msg=bad):
                defi_risk.validate_address(bad, "solana")

    def test_urls_only_target_allowlisted_hosts(self):
        expect = {"ethereum": "1", "bsc": "56", "polygon": "137", "arbitrum": "42161", "optimism": "10",
                  "base": "8453", "avalanche": "43114"}
        for chain, cid in expect.items():
            u = defi_risk.goplus_url(chain, TOKEN)
            self.assertEqual(u, "https://api.gopluslabs.io/api/v1/token_security/" + cid
                             + "?contract_addresses=" + TOKEN.lower())
        self.assertEqual(defi_risk.goplus_url("solana", SOL_MINT),
                         "https://api.gopluslabs.io/api/v1/solana/token_security?contract_addresses=" + SOL_MINT)
        self.assertEqual(defi_risk.dexscreener_url("ethereum", TOKEN),
                         "https://api.dexscreener.com/latest/dex/tokens/" + TOKEN)
        with self.assertRaises(ValueError):
            defi_risk.goplus_url("ethereum", "0xnothex")
        for bad in ("http://api.dexscreener.com/x", "https://evil.example/x", "https://api.dexscreener.com.evil.io/",
                    "https://user@api.gopluslabs.io/", "https://api.gopluslabs.io:8443/", "file:///etc/passwd"):
            with self.assertRaises(ValueError, msg=bad):
                defi_risk._check_allowlisted(bad)


class FakeResp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class TestHttp(unittest.TestCase):
    def test_get_only_no_body_user_agent(self):
        seen = {}

        def fake_open(req, timeout=None):
            seen["req"], seen["timeout"] = req, timeout
            return FakeResp(b'{"pairs": []}')

        with mock.patch.object(defi_risk._OPENER, "open", side_effect=fake_open):
            out = defi_risk.fetch_dexscreener("ethereum", TOKEN, timeout=3)
        req = seen["req"]
        self.assertEqual(out, {"pairs": []})
        self.assertEqual(req.get_method(), "GET")
        self.assertIsNone(req.data)
        self.assertEqual(req.host, "api.dexscreener.com")
        self.assertIn("pretrade-guard", req.get_header("User-agent"))
        self.assertEqual(seen["timeout"], 3)

    def test_response_size_cap(self):
        with mock.patch.object(defi_risk, "MAX_RESPONSE_BYTES", 10), \
                mock.patch.object(defi_risk._OPENER, "open", return_value=FakeResp(b'{"pairs": [1, 2, 3, 4, 5]}')):
            with self.assertRaises(RuntimeError):
                defi_risk.fetch_goplus("ethereum", TOKEN)

    def test_redirects_are_refused(self):
        h = defi_risk._RefuseRedirects()
        self.assertIsNone(h.redirect_request(None, None, 302, "Found", {}, "http://169.254.169.254/"))
        self.assertTrue(any(isinstance(x, defi_risk._RefuseRedirects) for x in defi_risk._OPENER.handlers))


class TestParsers(unittest.TestCase):
    def test_dexscreener_filters_chain_and_base_and_picks_top(self):
        payload = dex(pair(liq=300_000, addr="0x" + "01" * 20, vol=10),
                      pair(liq=900_000, addr="0x" + "02" * 20, vol=20, age_h=48, chg=-3),
                      pair(liq=5_000_000, chain="base"),                       # other chain: ignored
                      pair(liq=7_000_000, base=WETH, quote=TOKEN.lower()))     # token on quote side
        m = defi_risk.parse_dexscreener(payload, "ethereum", TOKEN.lower(), now=NOW)
        self.assertEqual(m["pair_count"], 2)
        self.assertEqual(m["quote_side_pair_count"], 1)
        self.assertEqual(m["total_liquidity_usd"], 1_200_000)
        self.assertEqual(m["volume_24h_usd"], 30)
        self.assertEqual(m["top_pair"], "0x" + "02" * 20)
        self.assertEqual(m["dex"], "uniswap v3")
        self.assertAlmostEqual(m["pair_age_hours"], 48.0, places=2)
        self.assertEqual(m["price_change_24h_pct"], -3)
        self.assertEqual(m["price_usd"], 1.23)
        self.assertEqual(m["quote_symbol"], "WETH")

    def test_dexscreener_empty_and_garbage(self):
        m = defi_risk.parse_dexscreener({"schemaVersion": "1.0.0", "pairs": None}, "ethereum", TOKEN, now=NOW)
        self.assertEqual((m["pair_count"], m["total_liquidity_usd"], m["top_pair"]), (0, 0, None))
        for bad in ("nope", [], {"foo": 1}, {"pairs": "x"}):
            self.assertIsNone(defi_risk.parse_dexscreener(bad, "ethereum", TOKEN, now=NOW))

    def test_dexscreener_rejects_non_dexscreener_pair_urls(self):
        p = pair()
        p["url"] = "javascript:alert(1)"
        m = defi_risk.parse_dexscreener(dex(p), "ethereum", TOKEN, now=NOW)
        self.assertIsNone(m["pair_url"])

    def test_goplus_parsing(self):
        c, st = defi_risk.parse_goplus(gp(buy_tax="0.07", sell_tax="0.155", is_proxy="1",
                                          holders=holders(30, 15, 4, dead_pct=40)), "ethereum", TOKEN)
        self.assertEqual(st, "ok")
        self.assertEqual((c["buy_tax_pct"], c["sell_tax_pct"]), (7.0, 15.5))
        self.assertTrue(c["proxy"])
        self.assertFalse(c["honeypot"])
        self.assertTrue(c["open_source"])
        self.assertAlmostEqual(c["top10_holder_pct"], 49.0)  # dead address excluded
        self.assertAlmostEqual(c["lp_locked_pct"], 60.0)
        self.assertEqual(c["holder_count"], 1234)

    def test_goplus_unknown_flags_and_statuses(self):
        c, _ = defi_risk.parse_goplus(gp(is_honeypot="", buy_tax=""), "ethereum", TOKEN)
        self.assertIsNone(c["honeypot"])
        self.assertIsNone(c["buy_tax_pct"])
        self.assertEqual(defi_risk.parse_goplus({"code": 4029, "message": "too many requests"}, "ethereum", TOKEN),
                         (None, "unavailable"))
        self.assertEqual(defi_risk.parse_goplus({"code": 1, "result": {}}, "ethereum", TOKEN), (None, "no-record"))
        self.assertEqual(defi_risk.parse_goplus("x", "ethereum", TOKEN), (None, "unavailable"))
        c2, st = defi_risk.parse_goplus(gp_record(is_mintable="1"), "ethereum", TOKEN)  # bare record fixture
        self.assertEqual(st, "ok")
        self.assertTrue(c2["mintable"])

    def test_goplus_solana_mapping(self):
        rec = {"mintable": {"status": "1", "authority": []}, "freezable": {"status": "1"},
               "closable": {"status": "0"}, "balance_mutable_authority": {"status": "0"}, "non_transferable": "0",
               "transfer_fee": {}, "transfer_hook": [], "holder_count": "99",
               "metadata": {"name": "Jupiter", "symbol": "JUP"},
               "holders": [{"account": "A" * 40, "percent": "0.2", "tag": ""},
                           {"account": "1nc1nerator11111111111111111111111111111111", "percent": "0.5", "tag": ""}]}
        c, st = defi_risk.parse_goplus({"code": 1, "result": {SOL_MINT: rec}}, "solana", SOL_MINT)
        self.assertEqual(st, "ok")
        self.assertTrue(c["mintable"])
        self.assertTrue(c["freezable"])
        self.assertFalse(c["transfer_fee"])
        self.assertAlmostEqual(c["top10_holder_pct"], 20.0)
        self.assertEqual(c["token_symbol"], "JUP")
        r = ev(dex(pair(chain="solana", base=SOL_MINT, quote="So11111111111111111111111111111111111111112")),
               {"code": 1, "result": {SOL_MINT: rec}}, chain="solana", address=SOL_MINT)
        self.assertTrue({"MINTABLE", "SOL_FREEZE_AUTHORITY"} <= codes(r))
        rec2 = dict(rec, non_transferable="1", balance_mutable_authority={"status": "1"})
        r2 = ev(None, {"code": 1, "result": {SOL_MINT: rec2}}, chain="solana", address=SOL_MINT)
        self.assertEqual(r2.verdict, "BLOCK")
        self.assertTrue({"CANNOT_SELL_ALL", "SOL_BALANCE_MUTABLE", "PARTIAL_COVERAGE"} <= codes(r2))


class TestScoring(unittest.TestCase):
    def test_clean_token_passes(self):
        r = ev(dex(pair()), gp())
        self.assertEqual(r.verdict, "PASS")
        self.assertEqual(r.risk_score, 0)
        self.assertEqual(codes(r), {"TOKEN_NO_FLAGS"})
        self.assertEqual(r.sources, {"dexscreener": "ok", "goplus": "ok"})
        d = json.loads(json.dumps(r.to_dict(), allow_nan=False))
        for k in ("verdict", "risk_score", "findings", "market_summary", "contract_summary"):
            self.assertIn(k, d)
        for k in ("top_pair", "dex", "price_usd", "total_liquidity_usd", "volume_24h_usd", "fdv_usd", "pair_age_hours"):
            self.assertIn(k, d["market_summary"])
        for k in ("open_source", "honeypot", "buy_tax_pct", "sell_tax_pct", "proxy", "mintable", "hidden_owner",
                  "top10_holder_pct", "lp_locked_pct"):
            self.assertIn(k, d["contract_summary"])
        self.assertEqual(set(d["findings"][0]), {"severity", "code", "detail"})

    def test_block_rules(self):
        cases = [({"is_honeypot": "1"}, "HONEYPOT"), ({"cannot_sell_all": "1"}, "CANNOT_SELL_ALL"),
                 ({"selfdestruct": "1"}, "SELFDESTRUCT"), ({"buy_tax": "0.15"}, "HIGH_TAX"),
                 ({"sell_tax": "0.99"}, "HIGH_TAX"), ({"cannot_buy": "1"}, "CANNOT_BUY")]
        for over, code in cases:
            r = ev(dex(pair()), gp(**over))
            self.assertEqual(r.verdict, "BLOCK", over)
            self.assertIn(code, codes(r))
            self.assertGreaterEqual(r.risk_score, 80)

    def test_tax_boundaries(self):
        self.assertIn("MODERATE_TAX", codes(ev(dex(pair()), gp(sell_tax="0.05"))))
        self.assertIn("MODERATE_TAX", codes(ev(dex(pair()), gp(buy_tax="0.1499"))))
        r = ev(dex(pair()), gp(buy_tax="0.0499"))
        self.assertEqual(r.verdict, "PASS")
        self.assertEqual(ev(dex(pair()), gp(sell_tax="0.07")).verdict, "WARN")

    def test_liquidity_rules(self):
        r = ev(dex(pair(liq=9_999)), gp())
        self.assertEqual(r.verdict, "BLOCK")
        self.assertIn("VERY_LOW_LIQUIDITY", codes(r))
        r = ev(dex(pair(liq=6_000), pair(liq=5_000, addr="0x" + "03" * 20)), gp())  # summed: 11k -> WARN not BLOCK
        self.assertEqual(r.verdict, "WARN")
        self.assertIn("LOW_LIQUIDITY", codes(r))
        self.assertEqual(ev(dex(pair(liq=100_000)), gp()).verdict, "PASS")
        r = ev(dex(), gp())
        self.assertEqual(r.verdict, "BLOCK")
        self.assertIn("NO_LIQUIDITY_PAIRS", codes(r))

    def test_warn_rules(self):
        cases = [({"is_open_source": "0"}, "NOT_OPEN_SOURCE"), ({"is_proxy": "1"}, "PROXY_CONTRACT"),
                 ({"is_mintable": "1"}, "MINTABLE"), ({"hidden_owner": "1"}, "HIDDEN_OWNER"),
                 ({"can_take_back_ownership": "1"}, "CAN_TAKE_BACK_OWNERSHIP"),
                 ({"holders": holders(20, 20, 10)}, "HOLDER_CONCENTRATION")]
        for over, code in cases:
            r = ev(dex(pair()), gp(**over))
            self.assertEqual(r.verdict, "WARN", over)
            self.assertIn(code, codes(r))
            self.assertGreater(r.risk_score, 0)
            self.assertLess(r.risk_score, 80)

    def test_holder_concentration_excludes_burn(self):
        self.assertEqual(ev(dex(pair()), gp(holders=holders(20, 20, 9, dead_pct=45))).verdict, "PASS")
        tagged = holders(30, 10, 9) + [{"address": "0x" + "cd" * 20, "tag": "Burn Address", "percent": "0.4"}]
        self.assertEqual(ev(dex(pair()), gp(holders=tagged)).verdict, "PASS")

    def test_market_warn_rules(self):
        self.assertIn("NEW_PAIR", codes(ev(dex(pair(age_h=23)), gp())))
        self.assertNotIn("NEW_PAIR", codes(ev(dex(pair(age_h=25)), gp())))
        self.assertIn("PRICE_CRASH_24H", codes(ev(dex(pair(chg=-50)), gp())))
        self.assertNotIn("PRICE_CRASH_24H", codes(ev(dex(pair(chg=-49.9)), gp())))
        self.assertIn("FDV_LIQUIDITY_RATIO", codes(ev(dex(pair(liq=200_000, fdv=20_000_001)), gp())))
        self.assertNotIn("FDV_LIQUIDITY_RATIO", codes(ev(dex(pair(liq=200_000, fdv=20_000_000)), gp())))

    def test_fdv_liquidity_large_cap_tuning(self):
        # v1.5: flag when (ratio > 100 and liquidity < $5M) or ratio > 500
        def fdv_flag(liq, fdv):
            return "FDV_LIQUIDITY_RATIO" in codes(ev(dex(pair(liq=liq, fdv=fdv)), gp()))
        # UNI-like large cap: $21.6M DEX liquidity, ~$3.46B FDV (160x) -> clean PASS
        uni = ev(dex(pair(liq=21_600_000, fdv=3_456_000_000)), gp())
        self.assertEqual(uni.verdict, "PASS")
        self.assertNotIn("FDV_LIQUIDITY_RATIO", codes(uni))
        # thin (< $5M) liquidity with the same 160x ratio -> WARN
        thin = ev(dex(pair(liq=4_000_000, fdv=640_000_000)), gp())
        self.assertEqual(thin.verdict, "WARN")
        self.assertIn("FDV_LIQUIDITY_RATIO", codes(thin))
        # > 500x always warns, even with deep liquidity
        extreme = ev(dex(pair(liq=20_000_000, fdv=10_100_000_000)), gp())
        self.assertEqual(extreme.verdict, "WARN")
        self.assertIn("FDV_LIQUIDITY_RATIO", codes(extreme))
        self.assertIn("500", next(f["detail"] for f in extreme.findings if f["code"] == "FDV_LIQUIDITY_RATIO"))
        # boundaries: $5M liquidity is "deep" (not < $5M); exactly 500x with deep liquidity is not > 500x
        self.assertFalse(fdv_flag(5_000_000, 800_000_000))
        self.assertTrue(fdv_flag(4_999_999, 800_000_000))
        self.assertFalse(fdv_flag(20_000_000, 10_000_000_000))
        self.assertTrue(fdv_flag(20_000_000, 10_000_020_000))
        self.assertTrue(fdv_flag(1_000_000, 500_000_000))      # 500x with thin liquidity: > 100x and < $5M
        self.assertFalse(fdv_flag(1_000_000, 100_000_000))     # exactly 100x is not > 100x
        self.assertTrue(fdv_flag(1_000_000, 100_000_001))
        self.assertTrue(fdv_flag(5_000_001, 2_600_000_000))    # 520x
        self.assertTrue(fdv_flag(6_000_000, 6_000_000_000))    # 1000x: flagged even with deep liquidity
        self.assertFalse(fdv_flag(6_000_000, 2_994_000_000))   # 499x with deep liquidity: fine

    def test_score_is_capped_and_deterministic(self):
        bad = gp(is_honeypot="1", cannot_sell_all="1", selfdestruct="1", buy_tax="0.5", sell_tax="0.5",
                 is_proxy="1", is_mintable="1", hidden_owner="1", is_open_source="0")
        r1 = ev(dex(pair(liq=50)), bad)
        r2 = ev(dex(pair(liq=50)), bad)
        self.assertEqual(r1.risk_score, 100)
        self.assertEqual(r1.to_dict(), r2.to_dict())


class TestDegradation(unittest.TestCase):
    def test_dexscreener_failure_still_scores_contract(self):
        def boom(*a, **k):
            raise urllib.error.URLError("timed out")
        r = defi_risk.analyze_token("ethereum", TOKEN, now=NOW, fetch_dex=boom, fetch_gp=lambda *a, **k: gp(is_honeypot="1"))
        self.assertEqual(r.verdict, "BLOCK")
        self.assertTrue({"HONEYPOT", "PARTIAL_COVERAGE"} <= codes(r))
        self.assertEqual(r.sources["dexscreener"], "unavailable")
        self.assertEqual(r.market_summary, {})

    def test_goplus_timeout_still_scores_market(self):
        def slow(*a, **k):
            raise socket.timeout("timed out")
        r = defi_risk.analyze_token("base", TOKEN, now=NOW, fetch_dex=lambda *a, **k: dex(pair(chain="base")), fetch_gp=slow)
        self.assertEqual(r.verdict, "WARN")
        self.assertIn("PARTIAL_COVERAGE", codes(r))
        self.assertEqual(r.sources, {"dexscreener": "ok", "goplus": "unavailable"})
        self.assertEqual(r.contract_summary, {})

    def test_goplus_rate_limited_or_no_record(self):
        r = ev(dex(pair()), {"code": 4029, "message": "too many requests"})
        self.assertEqual((r.verdict, r.sources["goplus"]), ("WARN", "unavailable"))
        r = ev(dex(pair()), {"code": 1, "result": {}})
        self.assertEqual(r.sources["goplus"], "no-record")
        self.assertIn("no security record", " ".join(f["detail"] for f in r.findings))

    def test_goplus_gateway_error_objects_are_unavailable_not_clean(self):
        # Regression (Bugbot, High): a dict lacking code/result must only count as a direct record when it
        # carries a recognised GoPlus field; error/gateway JSON must never be scored as a clean contract.
        for bad in ({"message": "service unavailable"}, {"error": "gateway timeout"}, {"message": "bad gateway"},
                    {"error": "rate limited", "status": 429}, {"foo": 1}):
            self.assertEqual(defi_risk.parse_goplus(bad, "ethereum", TOKEN), (None, "unavailable"), bad)
            r = ev(dex(pair()), bad)
            self.assertEqual(r.verdict, "WARN", bad)
            self.assertIn("PARTIAL_COVERAGE", codes(r))
            self.assertNotIn("TOKEN_NO_FLAGS", codes(r))
            self.assertEqual(r.sources["goplus"], "unavailable")
            self.assertEqual(r.contract_summary, {})
        r = ev(dex(pair()), {"error": "gateway timeout"}, chain="ethereum")
        self.assertNotEqual(r.verdict, "PASS")
        both = ev(None, {"message": "service unavailable"})
        self.assertIn("NO_COVERAGE", codes(both))
        sol = defi_risk.parse_goplus({"error": "gateway timeout"}, "solana", SOL_MINT)
        self.assertEqual(sol, (None, "unavailable"))
        self.assertEqual(defi_risk.parse_goplus({}, "ethereum", TOKEN), (None, "no-record"))

    def test_goplus_direct_records_with_known_fields_still_accepted(self):
        for rec in (gp_record(), {"is_honeypot": "0"}, {"holders": []}, {"trust_list": "1"},
                    {"metadata": {"name": "X", "symbol": "X"}, "mintable": {"status": "0"}}):
            summary, status = defi_risk.parse_goplus(rec, "ethereum" if "metadata" not in rec else "solana",
                                                     TOKEN if "metadata" not in rec else SOL_MINT)
            self.assertEqual(status, "ok", rec)
            self.assertIsNotNone(summary)
        for field in defi_risk.GOPLUS_RECORD_FIELDS:
            self.assertEqual(defi_risk._goplus_record({field: "0"}, "ethereum", TOKEN)[1], "ok", field)
        self.assertTrue({"is_honeypot", "buy_tax", "sell_tax", "trust_list", "transfer_hook",
                         "balance_mutable_authority"} <= defi_risk.GOPLUS_RECORD_FIELDS)
        self.assertTrue(ev(dex(pair()), gp_record(is_honeypot="1")).verdict == "BLOCK")

    def test_both_sources_down(self):
        def boom(*a, **k):
            raise OSError("network down")
        r = defi_risk.analyze_token("ethereum", TOKEN, now=NOW, fetch_dex=boom, fetch_gp=lambda *a, **k: "not json")
        self.assertEqual(r.verdict, "WARN")
        self.assertIn("NO_COVERAGE", codes(r))
        self.assertGreaterEqual(r.risk_score, 50)

    def test_bad_json_is_degraded_not_crash(self):
        def bad(*a, **k):
            raise ValueError("Expecting value")
        r = defi_risk.analyze_token("ethereum", TOKEN, now=NOW, fetch_dex=bad, fetch_gp=lambda *a, **k: gp())
        self.assertIn("PARTIAL_COVERAGE", codes(r))

    def test_invalid_input_never_touches_network(self):
        with mock.patch.object(defi_risk, "_http_get_json", side_effect=no_network):
            for chain, addr in (("ethereum", "0x123"), ("tron", TOKEN), ("solana", TOKEN)):
                with self.assertRaises(ValueError):
                    defi_risk.analyze_token(chain, addr)


class TestOfflineFileAndCli(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        p = mock.patch.object(defi_risk, "_http_get_json", side_effect=no_network)
        p.start()
        self.addCleanup(p.stop)

    def fixture(self, name, obj):
        path = os.path.join(self.tmp.name, name)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(obj, fh)
        return path

    def test_load_fixture(self):
        p = self.fixture("ok.json", {"chain": "ethereum", "address": TOKEN, "now": NOW, "dexscreener": dex(pair()),
                                     "goplus": gp()})
        r = defi_risk.load_token_risk_from_file(p)
        self.assertEqual(r.verdict, "PASS")
        self.assertEqual(r.sources, {"dexscreener": "fixture", "goplus": "fixture"})
        r2 = defi_risk.load_token_risk_from_file(self.fixture("partial.json", {"address": TOKEN, "now": NOW,
                                                                                "dexscreener": dex(pair()), "goplus": None}))
        self.assertIn("PARTIAL_COVERAGE", codes(r2))

    def test_fixture_errors(self):
        with self.assertRaises(ValueError):
            defi_risk.load_token_risk_from_file(self.fixture("bad.json", [1, 2]))
        with self.assertRaises(ValueError):
            defi_risk.load_token_risk_from_file(self.fixture("noaddr.json", {"dexscreener": dex()}))
        with self.assertRaises(ValueError):
            defi_risk.load_token_risk_from_file(self.fixture("badaddr.json", {"address": "0xzz", "dexscreener": dex()}))

    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = guard.main(argv)
        return rc, out.getvalue(), err.getvalue()

    def test_cli_file_json_and_text(self):
        p = self.fixture("hp.json", {"chain": "ethereum", "address": TOKEN, "now": NOW, "dexscreener": dex(pair()),
                                     "goplus": gp(is_honeypot="1")})
        rc, out, _ = self.run_cli(["token-risk", "--file", p, "--json"])
        self.assertEqual(rc, 2)
        d = json.loads(out)
        self.assertEqual(d["verdict"], "BLOCK")
        self.assertIn("HONEYPOT", {f["code"] for f in d["findings"]})
        p2 = self.fixture("ok.json", {"address": TOKEN, "now": NOW, "dexscreener": dex(pair()), "goplus": gp()})
        rc, out, _ = self.run_cli(["token-risk", "--file", p2])
        self.assertEqual(rc, 0)
        self.assertIn("TOKEN RISK", out)
        self.assertIn("[PASS]", out)
        self.assertIn("not financial advice", out)

    def test_cli_live_path_is_mocked_and_validated(self):
        fake = defi_risk.evaluate("ethereum", TOKEN, dex(pair()), gp(), now=NOW)
        with mock.patch.object(defi_risk, "analyze_token", return_value=fake) as m:
            rc, out, _ = self.run_cli(["token-risk", "--chain", "ethereum", "--address", TOKEN, "--json"])
        self.assertEqual(rc, 0)
        m.assert_called_once()
        self.assertEqual(json.loads(out)["verdict"], "PASS")
        rc, _, err = self.run_cli(["token-risk", "--chain", "ethereum", "--address", "0x1234"])
        self.assertEqual(rc, 1)
        self.assertIn("invalid EVM address", err)
        rc, _, err = self.run_cli(["token-risk", "--chain", "tron", "--address", TOKEN])
        self.assertEqual(rc, 1)
        rc, _, err = self.run_cli(["token-risk"])
        self.assertEqual(rc, 1)
        self.assertIn("--address", err)

    def test_existing_subcommands_still_registered(self):
        p = guard.build_parser()
        sub = next(a for a in p._actions if a.dest == "cmd")
        for name in ("execution", "oracle", "check-7702", "check-permit", "scan-url", "scan-repo", "paper",
                     "backtest", "demo", "token-risk", "scan-calldata", "serve"):
            self.assertIn(name, sub.choices)


if __name__ == "__main__":
    unittest.main()
