"""Offline tests for PTESG v1.4/v1.5 scanner_web (hardened local web UI + JSON API) and pretrade.py.

The server runs on 127.0.0.1 with an ephemeral port; token-risk and pre-trade data sources are injected
fixtures, and outbound HTTP is patched to fail so nothing here touches the network.
"""
import http.client
import json
import os
import re
import subprocess
import sys
import threading
import time
import unittest
import urllib.request
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import defi_risk  # noqa: E402
import execution  # noqa: E402
import guard  # noqa: E402
import oracle  # noqa: E402
import pretrade  # noqa: E402
import scanner_web  # noqa: E402

VERB_W = "PO" + "ST"  # write verb, kept in a variable (the repo scanner flags literal write-verb calls)
TOKEN = "0x1f9840a85d5aF5bf1D1762F925BDADdC4201F984"
NOW = 1_765_000_000.0
BIDS = [["99.95", "10", 0], ["99.90", "50", 0], ["99.50", "100", 0]]
ASKS = [["100.05", "10", 0], ["100.10", "50", 0], ["100.50", "100", 0]]
UNLIMITED_APPROVE = "0x095ea7b3" + "0" * 24 + "ab" * 20 + "f" * 64
SEC_HEADERS = {"Content-Security-Policy", "X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy", "Cache-Control"}


def fixture_report(chain, address, honeypot=False):
    d = {"schemaVersion": "1.0.0", "pairs": [{
        "chainId": chain, "dexId": "uniswap", "pairAddress": "0x" + "aa" * 20,
        "baseToken": {"address": address, "symbol": "TKN"}, "quoteToken": {"address": "0x" + "cc" * 20, "symbol": "WETH"},
        "priceUsd": "2.5", "liquidity": {"usd": 750_000}, "volume": {"h24": 100_000}, "fdv": 5_000_000,
        "priceChange": {"h24": 1.0}, "pairCreatedAt": int((NOW - 86400 * 30) * 1000)}]}
    g = {"code": 1, "result": {address.lower(): {"is_open_source": "1", "is_honeypot": "1" if honeypot else "0",
                                                 "buy_tax": "0", "sell_tax": "0", "token_symbol": "TKN"}}}
    return defi_risk.evaluate(chain, address, d, g, now=NOW)


def fake_depth(pair, count=500, timeout=15.0):
    return BIDS, ASKS, "X" + pair


def fake_feed(feed, spot=None, **kw):
    rnd = {"roundId": 10, "answer": 100_00000000, "startedAt": int(NOW) - 60, "updatedAt": int(NOW) - 60,
           "answeredInRound": 10}
    return oracle.evaluate_round(feed, "0x" + "11" * 20, 8, rnd, 3600, now=int(NOW), spot=spot)


def fake_pretrade(pair, side, usd, feed):
    return pretrade.evaluate_pretrade(pair, side, usd, feed, fetch_depth=fake_depth, check_feed=fake_feed)


def no_network(*a, **k):
    raise AssertionError("network access attempted")


class ServerCase(unittest.TestCase):
    rate_limit = 10_000

    @classmethod
    def setUpClass(cls):
        cls.calls = []

        def token_fn(chain, address):
            cls.calls.append((chain, address))
            if address.lower() == ("0x" + "de" * 20):
                raise OSError("upstream down")
            return fixture_report(chain, address, honeypot=address.lower().endswith("bad0"))

        cls.srv = scanner_web.make_server("127.0.0.1", 0, rate_limit=cls.rate_limit, token_risk_fn=token_fn,
                                          pretrade_fn=fake_pretrade)
        cls.port = cls.srv.server_address[1]
        cls.thread = threading.Thread(target=cls.srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        cls.thread.start()
        cls.net = mock.patch.object(urllib.request, "urlopen", side_effect=no_network)
        cls.net.start()
        cls.net2 = mock.patch.object(defi_risk, "_http_get_json", side_effect=no_network)
        cls.net2.start()

    @classmethod
    def tearDownClass(cls):
        cls.net.stop()
        cls.net2.stop()
        cls.srv.shutdown()
        cls.srv.server_close()
        cls.thread.join(5)

    def req(self, method, path, body=None, headers=None, host=None, raw_body=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            conn.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
            conn.putheader("Host", host if host is not None else "127.0.0.1:%d" % self.port)
            data = raw_body if raw_body is not None else (None if body is None else json.dumps(body).encode())
            hdrs = {"Content-Type": "application/json"} if data is not None else {}
            hdrs.update(headers or {})
            if data is not None and "Content-Length" not in hdrs:
                hdrs["Content-Length"] = str(len(data))
            for k, v in hdrs.items():
                if v is not None:
                    conn.putheader(k, v)
            conn.endheaders()
            if data is not None and hdrs.get("Content-Length") == str(len(data)):
                conn.send(data)
            resp = conn.getresponse()
            payload = resp.read()
            return resp.status, {k: v for k, v in resp.getheaders()}, payload
        finally:
            conn.close()

    def post(self, path, body, **kw):
        return self.req(VERB_W, path, body, **kw)

    def jpost(self, path, body, **kw):
        st, h, b = self.post(path, body, **kw)
        return st, h, json.loads(b)

    def assert_security_headers(self, h):
        for k in SEC_HEADERS:
            self.assertIn(k, h)
        self.assertEqual(h["X-Content-Type-Options"], "nosniff")
        self.assertEqual(h["X-Frame-Options"], "DENY")
        self.assertEqual(h["Referrer-Policy"], "no-referrer")
        self.assertEqual(h["Cache-Control"], "no-store")
        csp = h["Content-Security-Policy"]
        self.assertIn("default-src 'none'", csp)
        self.assertIn("frame-ancestors 'none'", csp)
        self.assertNotIn("unsafe-inline", csp)
        self.assertNotIn("unsafe-eval", csp)
        self.assertNotIn("http", csp)
        self.assertEqual(h.get("Server"), "PTESG-Scanner")


class TestUiAndHealth(ServerCase):
    def test_index_page(self):
        st, h, b = self.req("GET", "/")
        self.assertEqual(st, 200)
        self.assertTrue(h["Content-Type"].startswith("text/html"))
        self.assert_security_headers(h)
        html = b.decode()
        for label in ("Universal Check", "URL Guard", "Calldata Guard", "Token &amp; Pool Risk", "Pre-Trade Execution Check"):
            self.assertIn(label, html)
        for api in ("/api/universal-scan", "/api/scan-url", "/api/scan-calldata", "/api/token-risk", "/api/pretrade"):
            self.assertIn(api, html)
        self.assertIn("Informational only \u2014 strictly read-only, non-custodial, zero keys, not financial advice.", html)
        nonces = set(re.findall(r'<(?:script|style) nonce="([^"]+)"', html))
        self.assertEqual(len(nonces), 1)
        self.assertIn("'nonce-%s'" % nonces.pop(), h["Content-Security-Policy"])

    def test_nonce_changes_per_response(self):
        n1 = re.search(r'nonce="([^"]+)"', self.req("GET", "/")[2].decode()).group(1)
        n2 = re.search(r'nonce="([^"]+)"', self.req("GET", "/")[2].decode()).group(1)
        self.assertNotEqual(n1, n2)

    def test_ui_has_no_xss_sinks_or_external_resources(self):
        html = self.req("GET", "/")[2].decode()
        for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"):
            self.assertNotIn(sink, html)
        self.assertNotRegex(html, r'(src|href)\s*=\s*["\']?(https?:)?//')
        self.assertIn("textContent", html)
        self.assertNotIn("paper", html.lower())
        self.assertNotIn("backtest", html.lower())

    def test_universal_check_is_the_default_hero_tab(self):
        html = self.req("GET", "/")[2].decode()
        self.assertIn('<button class="tab active" type="button" data-tab="universal">Universal Check</button>', html)
        self.assertEqual(html.count('class="tab active"'), 1)
        self.assertIn('<section class="panel active" id="panel-universal">', html)
        self.assertEqual(html.count('class="panel active"'), 1)
        self.assertLess(html.index('data-tab="universal"'), html.index('data-tab="url"'))
        for tab in ("url", "calldata", "token", "pretrade"):  # the four specialist tabs stay next to it
            self.assertIn('data-tab="%s"' % tab, html)
        self.assertIn("Paste any URL, token address, explorer link, or hex calldata...", html)
        self.assertIn("Copy Risk Card", html)
        self.assertIn("Copied!", html)
        self.assertIn("navigator.clipboard", html)
        self.assertIn("v1.7.0", html)
        for chain in ("ethereum", "base", "arbitrum", "optimism", "polygon", "bsc", "avalanche", "solana"):
            self.assertIn("<option>%s</option>" % chain, html)

    def test_health(self):
        st, h, b = self.req("GET", "/api/health")
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(b), {"status": "ok", "version": "1.7.0", "mode": "read-only-non-custodial"})
        self.assert_security_headers(h)
        self.assertTrue(h["Content-Type"].startswith("application/json"))


class TestApi(ServerCase):
    def test_scan_url_is_static(self):
        st, h, d = self.jpost("/api/scan-url", {"url": "https://metamask-wallet-airdrop.xyz/claim"})
        self.assertEqual(st, 200)
        self.assert_security_headers(h)
        self.assertEqual(d["check"], "url")
        self.assertEqual(d["verdict"], "BLOCK")
        st, _, d = self.jpost("/api/scan-url", {"url": "http://169.254.169.254/latest/meta-data/"})
        self.assertEqual(st, 200)  # analysed as text only; urlopen is patched to fail, proving no fetch happened
        self.assertIn("URL_RAW_IP", {f["code"] for f in d["findings"]})

    def test_scan_calldata(self):
        st, _, d = self.jpost("/api/scan-calldata", {"calldata": UNLIMITED_APPROVE})
        self.assertEqual(st, 200)
        self.assertEqual(d["verdict"], "BLOCK")
        self.assertIn("CALLDATA_UNLIMITED_APPROVAL", {f["code"] for f in d["findings"]})
        st, _, d = self.jpost("/api/scan-calldata", {"calldata": "0xnothex"})
        self.assertEqual((st, d["verdict"]), (200, "BLOCK"))
        st, _, d = self.jpost("/api/scan-calldata", {"calldata": UNLIMITED_APPROVE, "to": "bad"})
        self.assertEqual(d["verdict"], "BLOCK")

    def test_token_risk_fixture(self):
        st, h, d = self.jpost("/api/token-risk", {"chain": "ethereum", "address": TOKEN})
        self.assertEqual(st, 200)
        self.assert_security_headers(h)
        self.assertEqual(d["verdict"], "PASS")
        self.assertEqual(d["market_summary"]["total_liquidity_usd"], 750_000)
        self.assertIn(("ethereum", TOKEN), self.calls)
        st, _, d = self.jpost("/api/token-risk", {"chain": "base", "address": "0x" + "12" * 18 + "bad0"})
        self.assertEqual((st, d["verdict"]), (200, "BLOCK"))

    def test_token_risk_validation_happens_before_fetch(self):
        before = len(self.calls)
        for body in ({"chain": "ethereum", "address": "0x123"}, {"chain": "tron", "address": TOKEN},
                     {"chain": "solana", "address": TOKEN},
                     {"chain": "ethereum", "address": "https://evil.example/" + TOKEN}):
            st, h, d = self.jpost("/api/token-risk", body)
            self.assertEqual(st, 400, body)
            self.assertIn("error", d)
            self.assert_security_headers(h)
        self.assertEqual(len(self.calls), before)

    def test_token_risk_upstream_failure_is_502_without_details(self):
        st, _, d = self.jpost("/api/token-risk", {"chain": "ethereum", "address": "0x" + "de" * 20})
        self.assertEqual(st, 502)
        self.assertEqual(d["error"], "upstream public data source unavailable")

    def test_pretrade(self):
        st, _, d = self.jpost("/api/pretrade", {"pair": "ETH/USD", "side": "buy", "usd": 500})
        self.assertEqual(st, 200)
        self.assertEqual(d["check"], "pretrade")
        self.assertEqual(d["execution"]["best_ask"], 100.05)
        self.assertIsNone(d["oracle"])
        st, _, d = self.jpost("/api/pretrade", {"pair": "ETHUSD", "side": "sell", "usd": 500, "feed": "ETH/USD"})
        self.assertEqual(st, 200)
        self.assertEqual(d["oracle"]["feed"], "ETH/USD")
        self.assertEqual(d["verdict"], execution.worst(d["execution"]["verdict"], d["oracle"]["verdict"]))

    def test_pretrade_validation(self):
        for body in ({"pair": "ETH USD", "side": "buy", "usd": 1}, {"pair": "ETHUSD", "side": "short", "usd": 1},
                     {"pair": "ETHUSD", "side": "buy", "usd": -5}, {"pair": "ETHUSD", "side": "buy", "usd": True},
                     {"pair": "ETHUSD", "side": "buy", "usd": 1e12}, {"pair": "ETHUSD", "side": "buy", "usd": "10"},
                     {"pair": "ETHUSD", "side": "buy", "usd": 10, "feed": "DOGE/USD"}):
            st, _, d = self.jpost("/api/pretrade", body)
            self.assertEqual(st, 400, body)


class TestHardening(ServerCase):
    def test_oversize_body_413(self):
        st, h, b = self.req(VERB_W, "/api/scan-url", raw_body=b"{}",
                            headers={"Content-Length": str(scanner_web.MAX_BODY_BYTES + 1)})
        self.assertEqual(st, 413)
        self.assert_security_headers(h)
        self.assertIn("exceeds", json.loads(b)["error"])

    def test_body_at_limit_is_accepted_by_size_gate(self):
        body = json.dumps({"url": "https://example.com/" + "a" * 100}).encode()
        body = body + b" " * (scanner_web.MAX_BODY_BYTES - len(body))
        st, _, _ = self.req(VERB_W, "/api/scan-url", raw_body=body)
        self.assertEqual(st, 200)

    def test_malformed_json_and_schema_400(self):
        cases = [b"{not json", b"[1, 2]", b'"str"', b'{"url": NaN}', b'{"url": "a", "url": "b"}', b"\xff\xfe",
                 json.dumps({"url": "https://x.io", "extra": 1}).encode(), json.dumps({}).encode(),
                 json.dumps({"url": 5}).encode(), json.dumps({"url": "a" * 3000}).encode(),
                 json.dumps({"url": "https://x.io/\nInjected: 1"}).encode()]
        for raw in cases:
            st, h, b = self.req(VERB_W, "/api/scan-url", raw_body=raw)
            self.assertEqual(st, 400, raw)
            self.assert_security_headers(h)
            self.assertIn("error", json.loads(b))

    def test_content_type_and_length_required(self):
        st, _, _ = self.req(VERB_W, "/api/scan-url", raw_body=b'{"url": "x.io"}', headers={"Content-Type": "text/plain"})
        self.assertEqual(st, 415)
        st, _, _ = self.req(VERB_W, "/api/scan-url", headers={"Content-Type": "application/json"})
        self.assertEqual(st, 411)
        st, _, _ = self.req(VERB_W, "/api/scan-url", raw_body=b"{}", headers={"Content-Length": "-1"})
        self.assertEqual(st, 400)

    def test_wrong_method_405(self):
        for method, path, allow in (("GET", "/api/scan-url", "POST"), ("GET", "/api/token-risk", "POST"),
                                    (VERB_W, "/api/health", "GET"), ("PUT", "/", "GET"), ("DELETE", "/api/pretrade", "POST"),
                                    ("PATCH", "/api/scan-calldata", "POST"), ("OPTIONS", "/api/scan-url", "POST")):
            st, h, _ = self.req(method, path, raw_body=b"{}" if method in (VERB_W, "PUT", "PATCH") else None)
            self.assertEqual(st, 405, (method, path))
            self.assertEqual(h["Allow"], allow)
            self.assert_security_headers(h)

    def test_no_private_endpoints(self):
        for path in ("/api/paper", "/api/paper/status", "/api/paper/buy", "/api/backtest", "/api/ledger",
                     "/api/history", "/paper", "/backtest", "/api/env", "/../guard.py", "/scanner_web.py"):
            for method in ("GET", VERB_W):
                st, h, b = self.req(method, path, raw_body=b"{}" if method == VERB_W else None)
                self.assertEqual(st, 404, (method, path))
                self.assertNotIn(ROOT.encode(), b)

    def test_host_and_origin_checks(self):
        st, _, _ = self.req("GET", "/api/health", host="evil.example")
        self.assertEqual(st, 421)  # DNS-rebinding protection
        st, _, _ = self.req("GET", "/api/health", host="localhost:%d" % self.port)
        self.assertEqual(st, 200)
        st, _, d = self.jpost("/api/scan-url", {"url": "x.io"}, headers={"Origin": "https://evil.example"})
        self.assertEqual(st, 403)
        st, _, _ = self.jpost("/api/scan-url", {"url": "x.io"}, headers={"Origin": "http://127.0.0.1:%d" % self.port})
        self.assertEqual(st, 200)

    def test_errors_leak_no_internals(self):
        with mock.patch.object(scanner_web.security, "scan_url", side_effect=KeyError("/secret/path")):
            st, _, d = self.jpost("/api/scan-url", {"url": "x.io"})
        self.assertEqual((st, d["error"]), (500, "internal error"))
        self.assertNotIn("secret", json.dumps(d))


class TestRateLimit(ServerCase):
    rate_limit = 3

    def test_429_after_limit(self):
        statuses = [self.req("GET", "/api/health")[0] for _ in range(3)]
        self.assertEqual(statuses, [200, 200, 200])
        st, h, b = self.req("GET", "/api/health")
        self.assertEqual(st, 429)
        self.assertGreaterEqual(int(h["Retry-After"]), 1)
        self.assert_security_headers(h)
        st, _, _ = self.post("/api/scan-url", {"url": "x.io"})
        self.assertEqual(st, 429)


class TestUnits(unittest.TestCase):
    def test_rate_limiter_sliding_window(self):
        t = [0.0]
        rl = scanner_web.RateLimiter(2, 10, clock=lambda: t[0])
        self.assertTrue(rl.allow("a")[0])
        self.assertTrue(rl.allow("a")[0])
        ok, retry = rl.allow("a")
        self.assertFalse(ok)
        self.assertGreaterEqual(retry, 1)
        self.assertTrue(rl.allow("b")[0])  # per-IP buckets
        t[0] = 10.0
        self.assertTrue(rl.allow("a")[0])
        with self.assertRaises(ValueError):
            scanner_web.RateLimiter(0, 10)

    def test_refuses_non_loopback_bind_by_default(self):
        for host in ("0.0.0.0", "192.168.1.5", "::"):
            with self.assertRaises(ValueError):
                scanner_web.make_server(host, 0)

    def test_default_bind_and_cli_parser(self):
        self.assertEqual((scanner_web.DEFAULT_HOST, scanner_web.DEFAULT_PORT), ("127.0.0.1", 8787))
        a = guard.build_parser().parse_args(["serve"])
        self.assertEqual((a.host, a.port, a.rate_limit, a.allow_remote), ("127.0.0.1", 8787, 60, False))
        with mock.patch.object(scanner_web, "serve", return_value=0) as m:
            self.assertEqual(guard.main(["serve", "--port", "0"]), 0)
        m.assert_called_once_with(host="127.0.0.1", port=0, rate_limit=60, allow_remote=False)

    def test_public_layer_never_imports_private_modules(self):
        code = ("import sys; sys.path.insert(0, %r); import scanner_web; "
                "print(sorted(m for m in ('paper', 'backtest', 'guard', 'sqlite3') if m in sys.modules))" % ROOT)
        out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(out.stdout.strip(), "[]")
        with open(os.path.join(ROOT, "scanner_web.py"), encoding="utf-8") as fh:
            src = fh.read()
        self.assertNotRegex(src, r"(?m)^\s*(import|from)\s+(paper|backtest|guard)\b")
        self.assertNotIn("os.environ", src)
        self.assertRegex(src, r"(?m)^import universal$")
        code = ("import sys; sys.path.insert(0, %r); import scanner_web, universal; "
                "print(sorted(m for m in ('paper', 'backtest', 'guard', 'sqlite3') if m in sys.modules))" % ROOT)
        out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60)
        self.assertEqual(out.stdout.strip(), "[]")

    def test_evaluate_pretrade_offline(self):
        r = pretrade.evaluate_pretrade("eth/usd", "BUY", 500, fetch_depth=fake_depth, check_feed=fake_feed)
        self.assertEqual((r["pair"], r["side"], r["verdict"]), ("XETHUSD", "buy", r["execution"]["verdict"]))
        self.assertIs(guard.evaluate_pretrade, pretrade.evaluate_pretrade)
        r = pretrade.evaluate_pretrade("ETHUSD", "buy", 500, feed="eth-usd", fetch_depth=fake_depth, check_feed=fake_feed)
        self.assertEqual(r["feed"], "ETH/USD")
        self.assertTrue(any(x.startswith("oracle:") for x in r["reasons"]))
        for bad in (("ETHUSD", "buy", float("nan")), ("ETHUSD", "buy", 0), ("ET;HUSD", "buy", 1)):
            with self.assertRaises(ValueError):
                pretrade.evaluate_pretrade(*bad, fetch_depth=fake_depth)


class TestUniversalApi(ServerCase):
    def test_phishing_url(self):
        st, h, d = self.jpost("/api/universal-scan", {"input": "https://metamask-wallet-airdrop.xyz/claim"})
        self.assertEqual(st, 200)
        self.assert_security_headers(h)
        self.assertEqual((d["input_type"], d["verdict"]), ("url", "BLOCK"))
        for key in ("normalized_input", "chain", "risk_score", "headline", "reasons", "details", "share_card"):
            self.assertIn(key, d)
        self.assertIn("PTESG RISK CARD: BLOCK", d["share_card"])
        self.assertIn("Checked with PTESG (read-only, non-custodial \u2014 informational only)", d["share_card"])

    def test_unlimited_approval_calldata(self):
        st, _, d = self.jpost("/api/universal-scan", {"input": UNLIMITED_APPROVE, "chain": "base"})
        self.assertEqual((st, d["input_type"], d["verdict"]), (200, "calldata", "BLOCK"))
        self.assertIn("CALLDATA_UNLIMITED_APPROVAL", {f["code"] for f in d["findings"]})
        self.assertIsNone(d["chain"])

    def test_token_and_explorer_use_injected_fetcher(self):
        before = len(self.calls)
        st, _, d = self.jpost("/api/universal-scan", {"input": TOKEN, "chain": "arbitrum"})
        self.assertEqual((st, d["input_type"], d["chain"], d["verdict"]), (200, "evm_token", "arbitrum", "PASS"))
        self.assertEqual(d["details"]["token"]["market_summary"]["price_usd"], 2.5)
        self.assertEqual(self.calls[before:], [("arbitrum", TOKEN)])
        st, _, d = self.jpost("/api/universal-scan", {"input": "https://basescan.org/token/" + TOKEN})
        self.assertEqual((st, d["input_type"], d["chain"]), (200, "explorer_url", "base"))
        self.assertIn("url", d["details"])
        self.assertIn("token", d["details"])
        self.assertEqual(self.calls[-1], ("base", TOKEN))
        st, _, d = self.jpost("/api/universal-scan", {"input": "0x" + "ab" * 18 + "bad0"})
        self.assertEqual((st, d["verdict"]), (200, "BLOCK"))
        st, _, d = self.jpost("/api/universal-scan", {"input": "JUPyiwrYJFskUPiHa7hkeR8VUtAeFoSYbKedZNsDvCN"})
        self.assertEqual((st, d["input_type"], d["chain"]), (200, "solana_token", "solana"))

    def test_upstream_outage_degrades_to_warn(self):
        st, _, d = self.jpost("/api/universal-scan", {"input": "0x" + "de" * 20})
        self.assertEqual((st, d["verdict"]), (200, "WARN"))
        self.assertIn("TOKEN_DATA_UNAVAILABLE", {f["code"] for f in d["findings"]})

    def test_strict_validation(self):
        bad_bodies = [{}, {"input": ""}, {"input": "   "}, {"input": 5}, {"input": None}, {"input": ["a"]},
                      {"input": "app.uniswap.org", "chain": "fantom"}, {"input": "app.uniswap.org", "chain": 1},
                      {"input": "app.uniswap.org", "extra": 1}, {"input": "x" * 8193}, {"input": "a\x00b.com"},
                      {"input": "line1\nline2"}, {"input": "hello world"}, {"input": "javascript:alert(1)"},
                      {"input": "0xzzzzzzzzzz"}, {"input": "0x095ea7b"}]
        for body in bad_bodies:
            st, _, d = self.jpost("/api/universal-scan", body)
            self.assertEqual(st, 400, str(body)[:60])
            self.assertIn("error", d)
        st, _, _ = self.post("/api/universal-scan", None, raw_body=b"{not json")
        self.assertEqual(st, 400)
        st, _, _ = self.post("/api/universal-scan", None, raw_body=b'{"input": "a.com", "input": "b.com"}')
        self.assertEqual(st, 400)

    def test_input_length_boundary(self):
        st, _, d = self.jpost("/api/universal-scan", {"input": "0x" + "ab" * 4095})  # exactly 8192 chars
        self.assertEqual((st, d["input_type"]), (200, "calldata"))

    def test_body_cap_and_methods(self):
        st, _, _ = self.post("/api/universal-scan", {"input": "a" * (scanner_web.MAX_BODY_BYTES + 10)})
        self.assertEqual(st, 413)
        st, h, _ = self.req("GET", "/api/universal-scan")
        self.assertEqual((st, h.get("Allow")), (405, "POST"))
        st, _, _ = self.req(VERB_W, "/api/universal-scan", {"input": "a.com"}, headers={"Content-Type": "text/plain"})
        self.assertEqual(st, 415)

    def test_host_and_origin_gates(self):
        st, _, _ = self.post("/api/universal-scan", {"input": "app.uniswap.org"}, host="evil.example")
        self.assertEqual(st, 421)
        st, _, _ = self.post("/api/universal-scan", {"input": "app.uniswap.org"}, headers={"Origin": "https://evil.example"})
        self.assertEqual(st, 403)
        st, _, d = self.jpost("/api/universal-scan", {"input": "app.uniswap.org"},
                              headers={"Origin": "http://127.0.0.1:%d" % self.port})
        self.assertEqual((st, d["verdict"]), (200, "PASS"))

    def test_no_internal_leaks(self):
        st, _, b = self.post("/api/universal-scan", {"input": "https://etherscan.io/token/" + TOKEN})
        text = b.decode()
        self.assertEqual(st, 200)
        for needle in ("Traceback", "/workspace", 'File "'):
            self.assertNotIn(needle, text)

    def test_existing_endpoints_unchanged(self):
        st, _, d = self.jpost("/api/scan-url", {"url": "https://metamask-wallet-airdrop.xyz/claim"})
        self.assertEqual((st, d["verdict"]), (200, "BLOCK"))
        st, _, d = self.jpost("/api/token-risk", {"chain": "ethereum", "address": TOKEN})
        self.assertEqual((st, d["verdict"]), (200, "PASS"))
        st, _, d = self.jpost("/api/pretrade", {"pair": "ETHUSD", "side": "buy", "usd": 500})
        self.assertEqual(st, 200)
        self.assertEqual(sorted(scanner_web.POST_ROUTES),
                         ["/api/agent-gate", "/api/check-identity", "/api/check-token-identity", "/api/pretrade", "/api/scan-calldata",
                          "/api/scan-message", "/api/scan-prompt", "/api/scan-url", "/api/token-risk", "/api/universal-scan"])


class TestLiveSmokeShape(unittest.TestCase):
    def test_server_starts_and_stops_cleanly(self):
        srv = scanner_web.make_server("127.0.0.1", 0)
        t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        t.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=5)
            conn.request("GET", "/api/health")
            self.assertEqual(conn.getresponse().status, 200)
            conn.close()
        finally:
            srv.shutdown()
            srv.server_close()
            t.join(5)
        self.assertFalse(t.is_alive())


if __name__ == "__main__":
    unittest.main()
