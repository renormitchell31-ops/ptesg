"""Offline tests for PTESG v1.5 universal.py (one-paste scanner + shareable Risk Card) and `guard.py check`.

Zero network: token data is injected via token_fixture / token_fn, and outbound HTTP is patched to fail.
"""
import contextlib
import io
import json
import os
import re
import subprocess
import sys
import unittest
import urllib.request
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import defi_risk  # noqa: E402
import guard  # noqa: E402
import security  # noqa: E402
import universal  # noqa: E402

NOW = 1_765_000_000.0
TOKEN = "0x1f9840a85d5aF5bf1D1762F925BDADdC4201F984"
SOL_MINT = "JUPyiwrYJFskUPiHa7hkeR8VUtAeFoSYbKedZNsDvCN"
UNLIMITED_APPROVE = "0x095ea7b3" + "0" * 24 + "ab" * 20 + "f" * 64
PERMIT2 = "000000000022d473030f116ddee9f6b43ac78ba3"
SAFE_APPROVE = "0x095ea7b3" + "0" * 24 + PERMIT2 + "%064x" % 1000
FOOTER = "Checked with PTESG (read-only, non-custodial \u2014 informational only)"


def pair(liq=500_000.0, fdv=10_000_000.0, chain="ethereum", base=TOKEN, symbol="TKN"):
    return {"chainId": chain, "dexId": "uniswap", "pairAddress": "0x" + "aa" * 20,
            "baseToken": {"address": base, "name": "Token", "symbol": symbol},
            "quoteToken": {"address": "0x" + "cc" * 20, "symbol": "WETH"},
            "priceUsd": "5.25", "volume": {"h24": 250_000.0}, "priceChange": {"h24": 1.5},
            "liquidity": {"usd": liq}, "fdv": fdv, "marketCap": fdv * 0.8,
            "pairCreatedAt": int((NOW - 400 * 86400) * 1000)}


def fixture(honeypot=False, symbol="TKN", **kw):
    rec = {"is_open_source": "1", "is_honeypot": "1" if honeypot else "0", "buy_tax": "0", "sell_tax": "0",
           "token_symbol": symbol, "holders": [{"address": "0x" + "%040x" % 1, "percent": "0.05", "tag": ""}]}
    return {"dexscreener": {"pairs": [pair(symbol=symbol, **kw)]},
            "goplus": {"code": 1, "result": {TOKEN.lower(): rec}}, "now": NOW}


def no_network(*a, **k):
    raise AssertionError("network access attempted in an offline test")


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = guard.main(argv)
    return rc, out.getvalue(), err.getvalue()


class OfflineCase(unittest.TestCase):
    def setUp(self):
        for target in (mock.patch.object(urllib.request, "urlopen", side_effect=no_network),
                       mock.patch.object(defi_risk, "_http_get_json", side_effect=no_network)):
            target.start()
            self.addCleanup(target.stop)


class TestClassify(OfflineCase):
    def kind(self, raw, chain="ethereum"):
        return universal.classify_input(raw, chain)

    def test_calldata(self):
        c = self.kind(UNLIMITED_APPROVE)
        self.assertEqual(c["input_type"], "calldata")
        self.assertIsNone(c["chain"])
        self.assertEqual(self.kind("0X095EA7B3")["normalized_input"], "0x095ea7b3")  # selector only, >= 10 chars
        self.assertEqual(self.kind("  " + UNLIMITED_APPROVE + "\n")["input_type"], "calldata")
        self.assertEqual(self.kind("0x" + "ab" * 4095)["input_type"], "calldata")  # exactly 8192 chars

    def test_calldata_rejects_malformed_hex(self):
        for bad in ("0x095ea7b", "0xzzzzzzzzzz", "0x", "0x1234", "0x" + "ab" * 20 + "c", "0x" + "g" * 40):
            with self.assertRaises(ValueError, msg=bad):
                self.kind(bad)

    def test_evm_token_and_chain_selection(self):
        c = self.kind(TOKEN)
        self.assertEqual((c["input_type"], c["chain"], c["address"]), ("evm_token", "ethereum", TOKEN))
        self.assertEqual(self.kind(TOKEN, "base")["chain"], "base")
        self.assertEqual(self.kind(TOKEN, "Arbitrum")["chain"], "arbitrum")
        self.assertEqual(self.kind(TOKEN, "solana")["chain"], "ethereum")  # EVM address never goes to Solana
        upper = self.kind("0X" + "A" * 40)
        self.assertEqual((upper["input_type"], upper["address"]), ("evm_token", "0x" + "A" * 40))  # 0X is normalised

    def test_solana_token(self):
        c = self.kind(SOL_MINT, "base")
        self.assertEqual((c["input_type"], c["chain"], c["address"]), ("solana_token", "solana", SOL_MINT))
        for not_sol in ("1" * 31, "1" * 45, "0" * 32, "O" * 32):
            with self.assertRaises(ValueError, msg=not_sol):
                self.kind(not_sol)

    def test_explorer_urls_extract_chain_and_address(self):
        evm = {"etherscan.io": "ethereum", "basescan.org": "base", "arbiscan.io": "arbitrum",
               "optimistic.etherscan.io": "optimism", "polygonscan.com": "polygon", "bscscan.com": "bsc",
               "snowtrace.io": "avalanche"}
        for host, chain in evm.items():
            c = self.kind("https://%s/token/%s" % (host, TOKEN))
            self.assertEqual((c["input_type"], c["chain"], c["address"]), ("explorer_url", chain, TOKEN), host)
        c = self.kind("https://solscan.io/token/" + SOL_MINT)
        self.assertEqual((c["input_type"], c["chain"], c["address"]), ("explorer_url", "solana", SOL_MINT))
        for chain in defi_risk.CHAINS:
            addr = SOL_MINT if chain == "solana" else TOKEN
            c = self.kind("https://dexscreener.com/%s/%s" % (chain, addr))
            self.assertEqual((c["input_type"], c["chain"], c["address"]), ("explorer_url", chain, addr), chain)
        self.assertEqual(self.kind("etherscan.io/token/" + TOKEN)["input_type"], "explorer_url")  # no scheme
        self.assertEqual(self.kind("https://www.etherscan.io/token/%s?a=0x1#code" % TOKEN)["chain"], "ethereum")
        self.assertEqual(self.kind("https://etherscan.io/token/%s/" % TOKEN)["input_type"], "explorer_url")

    def test_lookalike_or_malformed_explorer_links_are_plain_urls(self):
        for raw in ("https://etherscan.io.evil.example/token/" + TOKEN,
                    "https://evil.example/etherscan.io/token/" + TOKEN,
                    "https://etherscan.io@evil.example/token/" + TOKEN,
                    "https://etherscan.io/address/" + TOKEN,
                    "https://etherscan.io/token/0x1234",
                    "https://etherscan.io/token/" + SOL_MINT,
                    "https://solscan.io/token/" + TOKEN,
                    "https://dexscreener.com/fantom/" + TOKEN,
                    "https://dexscreener.com/ethereum/not-an-address",
                    "https://basescan.org:8443/token/" + TOKEN):
            self.assertEqual(self.kind(raw)["input_type"], "url", raw)

    def test_urls_and_bare_domains(self):
        for raw in ("https://app.uniswap.org/swap", "http://example.com", "app.uniswap.org", "uniswap.org/swap?x=1",
                    "https://metamask-wallet-airdrop.xyz/claim", "HTTPS://EXAMPLE.COM"):
            self.assertEqual(self.kind(raw)["input_type"], "url", raw)

    def test_rejects_bad_input(self):
        for bad in ("", "   ", "\n\t", None, 123, b"0x1234567890", "x" * 8193, "0x" + "ab" * 4096,
                    "hello world", "two words.com", "javascript:alert(1)", "ftp://example.com/x",
                    "file:///etc/passwd", "data:text/html,hi", "justaword", "bad\x00input.com", ".com"):
            with self.assertRaises(ValueError, msg=repr(bad)[:40]):
                self.kind(bad)
        with self.assertRaises(ValueError):
            self.kind(TOKEN, "fantom")
        with self.assertRaises(ValueError):
            self.kind(TOKEN, None)


class TestUniversalScan(OfflineCase):
    def scan(self, raw, chain="ethereum", **kw):
        return universal.universal_scan(raw, chain, **kw)

    def test_result_schema(self):
        r = self.scan(TOKEN, token_fixture=fixture())
        for key in ("input_type", "normalized_input", "chain", "verdict", "risk_score", "headline", "reasons",
                    "details", "share_card"):
            self.assertIn(key, r)
        self.assertIn(r["verdict"], ("PASS", "WARN", "BLOCK"))
        self.assertTrue(0 <= r["risk_score"] <= 100)
        self.assertIsInstance(r["reasons"], list)
        self.assertEqual(r["headline"].count("\n"), 0)
        json.dumps(r, allow_nan=False)

    def test_url_phishing_blocks(self):
        r = self.scan("https://metamask-wallet-airdrop.xyz/claim")
        self.assertEqual((r["input_type"], r["verdict"]), ("url", "BLOCK"))
        self.assertGreaterEqual(r["risk_score"], 80)
        self.assertIn("url", r["details"])
        self.assertNotIn("token", r["details"])
        self.assertIsNone(r["chain"])
        self.assertTrue(r["headline"].startswith("Do not proceed"))

    def test_url_clean_passes(self):
        r = self.scan("app.uniswap.org")
        self.assertEqual((r["input_type"], r["verdict"], r["risk_score"]), ("url", "PASS", 0))
        self.assertIn("No static red flags", r["headline"])

    def test_url_warn(self):
        r = self.scan("http://example.xyz/claim")
        self.assertEqual(r["verdict"], "WARN")
        self.assertTrue(r["headline"].startswith("Proceed with caution"))
        self.assertTrue(0 < r["risk_score"] < 80)

    def test_calldata_unlimited_approval_blocks(self):
        r = self.scan(UNLIMITED_APPROVE)
        self.assertEqual((r["input_type"], r["verdict"]), ("calldata", "BLOCK"))
        self.assertIn("CALLDATA_UNLIMITED_APPROVAL", {f["code"] for f in r["findings"]})
        self.assertEqual(r["details"]["calldata"]["details"]["function"], "approve(address,uint256)")
        self.assertIn("UNLIMITED", r["reasons"][0])

    def test_calldata_exact_amount_to_permit2_passes(self):
        r = self.scan(SAFE_APPROVE)
        self.assertEqual((r["input_type"], r["verdict"]), ("calldata", "PASS"))
        self.assertIn("No drainer patterns", r["headline"])

    def test_calldata_unknown_spender_warns(self):
        r = self.scan("0x095ea7b3" + "0" * 24 + "ab" * 20 + "%064x" % 5)
        self.assertEqual(r["verdict"], "WARN")

    def test_evm_token_pass_block_and_chain(self):
        r = self.scan(TOKEN, token_fixture=fixture())
        self.assertEqual((r["input_type"], r["chain"], r["verdict"]), ("evm_token", "ethereum", "PASS"))
        self.assertEqual(r["details"]["token"]["verdict"], "PASS")
        self.assertIn("TKN", r["headline"])
        r = self.scan(TOKEN, token_fixture=fixture(honeypot=True))
        self.assertEqual(r["verdict"], "BLOCK")
        self.assertIn("HONEYPOT", {f["code"] for f in r["findings"]})
        seen = []

        def fn(chain, address):
            seen.append((chain, address))
            return defi_risk.evaluate(chain, address, fixture()["dexscreener"], fixture()["goplus"], now=NOW)
        self.scan(TOKEN, "base", token_fn=fn)
        self.assertEqual(seen, [("base", TOKEN)])

    def test_large_cap_uni_style_passes(self):
        fx = fixture(liq=21_590_000.0, fdv=3_480_000_000.0, symbol="UNI")  # ~161x FDV/liquidity
        r = self.scan(TOKEN, token_fixture=fx)
        self.assertEqual(r["verdict"], "PASS")
        self.assertNotIn("FDV_LIQUIDITY_RATIO", {f["code"] for f in r["findings"]})
        thin = self.scan(TOKEN, token_fixture=fixture(liq=4_000_000.0, fdv=640_000_000.0))
        self.assertEqual(thin["verdict"], "WARN")

    def test_solana_token(self):
        fx = {"dexscreener": {"pairs": [pair(chain="solana", base=SOL_MINT, symbol="JUP")]}, "now": NOW}
        r = self.scan(SOL_MINT, "base", token_fixture=fx)
        self.assertEqual((r["input_type"], r["chain"]), ("solana_token", "solana"))
        self.assertEqual(r["details"]["token"]["chain"], "solana")
        self.assertEqual(r["verdict"], "WARN")  # partial coverage (no GoPlus record in the fixture)

    def test_explorer_url_runs_both_checks(self):
        calls = []

        def fn(chain, address):
            calls.append((chain, address))
            return defi_risk.evaluate(chain, address, fixture()["dexscreener"], fixture()["goplus"], now=NOW)
        r = self.scan("https://etherscan.io/token/" + TOKEN, token_fn=fn)
        self.assertEqual((r["input_type"], r["chain"], r["verdict"]), ("explorer_url", "ethereum", "PASS"))
        self.assertIn("url", r["details"])
        self.assertIn("token", r["details"])
        self.assertEqual(calls, [("ethereum", TOKEN)])
        self.assertEqual(r["details"]["url"]["check"], "url")

    def test_explorer_url_keeps_block_and_phishing_warning(self):
        bad = security.ScanReport("url", "BLOCK", [security.Finding("BLOCK", "URL_BRAND_IMPERSONATION", "fake brand host")],
                                  {"url": "x"})
        with mock.patch.object(security, "scan_url", return_value=bad) as m:
            r = self.scan("https://etherscan.io/token/" + TOKEN, token_fixture=fixture())
        m.assert_called_once()
        self.assertEqual(r["verdict"], "BLOCK")
        self.assertEqual(r["details"]["token"]["verdict"], "PASS")  # the clean token result does not hide the block
        self.assertIn("fake brand host", r["reasons"])
        self.assertGreaterEqual(r["risk_score"], 80)
        self.assertIn("fake brand host", r["headline"])

    def test_explorer_url_block_from_token_side(self):
        r = self.scan("https://basescan.org/token/" + TOKEN, token_fixture=fixture(honeypot=True))
        self.assertEqual((r["chain"], r["verdict"]), ("base", "BLOCK"))
        self.assertEqual(r["details"]["url"]["verdict"], "PASS")

    def test_dexscreener_pair_hint(self):
        fx = {"dexscreener": {"pairs": []}, "goplus": fixture()["goplus"], "now": NOW}
        r = self.scan("https://dexscreener.com/ethereum/" + TOKEN, token_fixture=fx)
        self.assertEqual(r["verdict"], "BLOCK")
        self.assertIn("DEXSCREENER_PAIR_URL_HINT", {f["code"] for f in r["findings"]})

    def test_token_source_outage_degrades_to_warn(self):
        def down(chain, address):
            raise OSError("upstream down")
        r = self.scan(TOKEN, token_fn=down)
        self.assertEqual(r["verdict"], "WARN")
        self.assertIn("TOKEN_DATA_UNAVAILABLE", {f["code"] for f in r["findings"]})
        r = self.scan("https://etherscan.io/token/" + TOKEN, token_fn=down)
        self.assertEqual((r["verdict"], r["details"]["url"]["verdict"]), ("WARN", "PASS"))

    def test_bad_fixture_and_bad_input_raise(self):
        with self.assertRaises(ValueError):
            self.scan(TOKEN, token_fixture={"nope": 1})
        with self.assertRaises(ValueError):
            self.scan("")
        with self.assertRaises(ValueError):
            self.scan("x" * 9000)
        with self.assertRaises(ValueError):
            self.scan("0xzzzzzzzzzz")

    def test_never_touches_network_for_static_inputs(self):
        for raw in (UNLIMITED_APPROVE, "https://example.com/claim", "app.uniswap.org"):
            self.scan(raw)  # urlopen / _http_get_json are patched to raise


class TestShareCard(OfflineCase):
    def test_card_format_block(self):
        r = universal.universal_scan(UNLIMITED_APPROVE)
        card = r["share_card"]
        lines = card.split("\n")
        self.assertEqual(lines[0], "\U0001F534 PTESG RISK CARD: BLOCK")
        self.assertTrue(lines[1].startswith("Target: calldata 0x095ea7b3 approve(address,uint256)"))
        self.assertTrue(lines[2].startswith("Type: Calldata"))
        self.assertRegex(lines[3], r"^Risk score: \d{1,3}/100 [\u2588\u2591]{10}$")
        self.assertIn("Top findings:", lines)
        self.assertEqual(lines[-1], FOOTER)
        self.assertTrue(card.endswith("Checked with PTESG (read-only, non-custodial \u2014 informational only)"))

    def test_card_badges_and_top_three(self):
        warn = universal.universal_scan("http://example.xyz/claim")
        self.assertTrue(warn["share_card"].startswith("\U0001F7E1 PTESG RISK CARD: WARN"))
        ok = universal.universal_scan("app.uniswap.org")
        self.assertTrue(ok["share_card"].startswith("\U0001F7E2 PTESG RISK CARD: PASS"))
        r = universal.universal_scan("http://metamask-wallet-airdrop.xyz/claim")
        numbered = [l for l in r["share_card"].split("\n") if re.match(r"^\d+\. ", l)]
        self.assertEqual(len(numbered), 3)
        self.assertGreater(len(r["findings"]), 3)
        self.assertLess(len(r["share_card"]), 1200)

    def test_card_token_target_and_score_bar(self):
        r = universal.universal_scan(TOKEN, token_fixture=fixture(symbol="UNI"))
        self.assertIn("Target: UNI on ethereum 0x1f98...F984", r["share_card"])
        self.assertIn("Type: Token (ethereum)", r["share_card"])
        self.assertIn("Risk score: %d/100" % r["risk_score"], r["share_card"])

    def test_card_neutralises_hostile_text(self):
        r = universal.universal_scan(TOKEN, token_fixture=fixture(symbol="EVIL\n@everyone [x](http://e)"))
        card = r["share_card"]
        target = [l for l in card.split("\n") if l.startswith("Target:")]
        self.assertEqual(len(target), 1)
        self.assertEqual(card.count("PTESG RISK CARD"), 1)
        self.assertNotIn("\r", card)
        self.assertTrue(all(len(l) <= 260 for l in card.split("\n")))

    def test_long_input_target_is_truncated(self):
        r = universal.universal_scan("https://example.com/" + "a" * 3000)
        target = [l for l in r["share_card"].split("\n") if l.startswith("Target:")][0]
        self.assertLessEqual(len(target), 100)
        self.assertTrue(target.endswith("..."))


class TestCli(OfflineCase):
    def test_check_json_and_exit_codes(self):
        rc, out, _ = run_cli(["check", UNLIMITED_APPROVE, "--json"])
        self.assertEqual(rc, 2)
        d = json.loads(out)
        self.assertEqual((d["input_type"], d["verdict"]), ("calldata", "BLOCK"))
        rc, out, _ = run_cli(["check", "app.uniswap.org", "--json"])
        self.assertEqual((rc, json.loads(out)["verdict"]), (0, "PASS"))
        rc, out, _ = run_cli(["check", "http://example.xyz/claim"])
        self.assertEqual(rc, 0)  # WARN does not fail
        self.assertIn("[WARN]", out)

    def test_check_text_output(self):
        rc, out, _ = run_cli(["check", UNLIMITED_APPROVE])
        self.assertEqual(rc, 2)
        self.assertIn("UNIVERSAL CHECK", out)
        self.assertIn("[BLOCK]", out)
        self.assertIn("CALLDATA_UNLIMITED_APPROVAL", out)

    def test_card_flag_prints_only_the_card(self):
        rc, out, _ = run_cli(["check", UNLIMITED_APPROVE, "--card"])
        self.assertEqual(rc, 2)
        self.assertEqual(out.rstrip("\n"), universal.universal_scan(UNLIMITED_APPROVE)["share_card"])
        self.assertTrue(out.startswith("\U0001F534 PTESG RISK CARD: BLOCK"))
        self.assertNotIn("UNIVERSAL CHECK", out)

    def test_offline_file_fixture_and_chain(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "fx.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(fixture(liq=21_590_000.0, fdv=3_480_000_000.0, symbol="UNI"), fh)
            rc, out, _ = run_cli(["check", TOKEN, "--chain", "ethereum", "--file", path, "--card"])
        self.assertEqual(rc, 0)
        self.assertIn("PASS", out.split("\n")[0])
        self.assertIn("UNI", out)

    def test_live_path_uses_analyze_token(self):
        fake = defi_risk.evaluate("base", TOKEN, {"pairs": [pair(chain="base")]}, fixture()["goplus"], now=NOW)
        with mock.patch.object(defi_risk, "analyze_token", return_value=fake) as m:
            rc, out, _ = run_cli(["check", TOKEN, "--chain", "base", "--json"])
        self.assertEqual(rc, 0)
        self.assertEqual(m.call_args[0][:2], ("base", TOKEN))
        self.assertEqual(json.loads(out)["chain"], "base")

    def test_errors_exit_1(self):
        for argv in (["check", ""], ["check", "hello world"], ["check", TOKEN, "--chain", "fantom"],
                     ["check", "0xzzzzzzzzzz"]):
            rc, _, err = run_cli(argv)
            self.assertEqual(rc, 1, argv)
            self.assertIn("error:", err)

    def test_subprocess_cli_end_to_end(self):
        p = subprocess.run([sys.executable, os.path.join(ROOT, "guard.py"), "check", UNLIMITED_APPROVE, "--card"],
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 2)
        self.assertIn("PTESG RISK CARD: BLOCK", p.stdout)
        self.assertIn(FOOTER, p.stdout)

    def test_existing_subcommands_intact(self):
        sub = next(a for a in guard.build_parser()._actions if a.dest == "cmd")
        for name in ("execution", "oracle", "check-7702", "check-permit", "scan-url", "scan-repo", "paper",
                     "backtest", "demo", "token-risk", "scan-calldata", "serve", "check"):
            self.assertIn(name, sub.choices)
        self.assertEqual(guard.VERSION, "1.7.0")


class TestModuleIsolation(unittest.TestCase):
    def test_universal_imports_only_security_and_defi_risk(self):
        with open(os.path.join(ROOT, "universal.py"), encoding="utf-8") as fh:
            src = fh.read()
        mods = set(re.findall(r"(?m)^\s*(?:import|from)\s+([A-Za-z_][\w.]*)", src))
        self.assertEqual(mods - {"__future__", "re", "urllib.parse"}, {"defi_risk", "security"})
        self.assertNotRegex(src, r"(?m)^\s*(import|from)\s+(guard|paper|backtest|execution|oracle|pretrade|scanner_web)\b")
        for token in ("os.environ", "subprocess", "socket", "open("):
            self.assertNotIn(token, src)

    def test_import_does_not_load_private_modules(self):
        code = ("import sys; sys.path.insert(0, %r); import universal; "
                "print(sorted(m for m in ('paper', 'backtest', 'guard', 'sqlite3') if m in sys.modules))" % ROOT)
        out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(out.stdout.strip(), "[]")


if __name__ == "__main__":
    unittest.main()
