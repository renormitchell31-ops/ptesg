"""Offline tests for PTESG v1.5.1 URL logger / OOB / tunnel / shortener checks. Zero network: URLs are never fetched."""
import json
import os
import socket
import subprocess
import sys
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import security  # noqa: E402
import universal  # noqa: E402


def codes(r):
    return {f.code for f in r.findings}


class NoNetwork(unittest.TestCase):
    def setUp(self):
        p1 = mock.patch.object(socket.socket, "connect", side_effect=AssertionError("network used"))
        p2 = mock.patch.object(socket, "create_connection", side_effect=AssertionError("network used"))
        p3 = mock.patch.object(socket, "getaddrinfo", side_effect=AssertionError("DNS used"))
        for p in (p1, p2, p3):
            p.start()
            self.addCleanup(p.stop)


class TestRequestLoggers(NoNetwork):
    BLOCK_CASES = {
        "https://webhook.site/33cf3d8c-c135-4684-9caa-e68e328ed725/x": "URL_REQUEST_LOGGER",
        "https://WEBHOOK.SITE/abc": "URL_REQUEST_LOGGER",
        "https://webhook.site./abc": "URL_REQUEST_LOGGER",
        "webhook.site/abc": "URL_REQUEST_LOGGER",
        "https://requestbin.com/r/abc": "URL_REQUEST_LOGGER",
        "https://requestbin.net/r/abc": "URL_REQUEST_LOGGER",
        "https://enxq1abc.m.pipedream.net/": "URL_REQUEST_LOGGER",
        "https://pipedream.net/": "URL_REQUEST_LOGGER",
        "https://myapp.beeceptor.com/": "URL_REQUEST_LOGGER",
        "https://abc.requestcatcher.com/test": "URL_REQUEST_LOGGER",
        "https://hookbin.com/bin/abc": "URL_REQUEST_LOGGER",
        "https://mockbin.org/bin/abc": "URL_REQUEST_LOGGER",
        "https://postb.in/abc": "URL_REQUEST_LOGGER",
        "https://ptsv2.com/t/abc/post": "URL_REQUEST_LOGGER",
        "https://ptsv3.com/t/abc/": "URL_REQUEST_LOGGER",
        "https://webhook.cool/at/abc": "URL_REQUEST_LOGGER",
        "https://typedwebhook.tools/abc": "URL_REQUEST_LOGGER",
        "https://abc123.interact.sh/": "URL_OOB_CALLBACK",
        "https://interact.sh/": "URL_OOB_CALLBACK",
        "https://x.oast.fun/": "URL_OOB_CALLBACK",
        "https://x.oast.pro/": "URL_OOB_CALLBACK",
        "https://x.oast.live/": "URL_OOB_CALLBACK",
        "https://x.oast.site/": "URL_OOB_CALLBACK",
        "https://x.oast.online/": "URL_OOB_CALLBACK",
        "https://x.oast.me/": "URL_OOB_CALLBACK",
        "https://abc.burpcollaborator.net/": "URL_OOB_CALLBACK",
        "https://abc.oastify.com/": "URL_OOB_CALLBACK",
        "http://abc.dnslog.cn/": "URL_OOB_CALLBACK",
        "http://abc.ceye.io/": "URL_OOB_CALLBACK",
        "https://canarytokens.com/about": "URL_OOB_CALLBACK",
        "https://x.canarytokens.org/": "URL_OOB_CALLBACK",
        "https://grabify.link/ABC123": "URL_IP_GRABBER",
        "https://iplogger.org/abc": "URL_IP_GRABBER",
        "https://iplogger.com/abc": "URL_IP_GRABBER",
        "https://iplogger.ru/abc": "URL_IP_GRABBER",
        "https://2no.co/abc": "URL_IP_GRABBER",
        "https://yip.su/abc": "URL_IP_GRABBER",
        "http://blasze.tk/abc": "URL_IP_GRABBER",
        "https://ps3cfw.com/abc": "URL_IP_GRABBER",
    }

    def test_block_cases(self):
        for u, code in self.BLOCK_CASES.items():
            with self.subTest(u=u):
                r = security.scan_url(u)
                self.assertEqual(r.verdict, "BLOCK", u)
                self.assertIn(code, codes(r), u)

    def test_subdomains_match(self):
        for u in ("https://a.webhook.site/x", "https://a.b.webhook.site/x", "https://sub.grabify.link/x"):
            self.assertEqual(security.scan_url(u).verdict, "BLOCK", u)

    def test_lookalikes_do_not_match(self):
        lookalikes = [
            "https://notwebhook.site.example.com/",
            "https://notwebhook.site/",
            "https://webhook.site.example.com/",
            "https://webhook.site.evil.io/x",
            "https://fakewebhook.site/",
            "https://webhook-site.com/",
            "https://myinteract.sh.example.org/",
            "https://notoast.fun/",
            "https://oast.fun.example.com/",
            "https://example.com/webhook.site/33cf3d8c-c135-4684-9caa-e68e328ed725",
            "https://example.com/?next=https://webhook.site/x",
            "https://ngrok-free.app.example.com/",
            "https://notbit.ly/",
        ]
        bad = {"URL_REQUEST_LOGGER", "URL_OOB_CALLBACK", "URL_IP_GRABBER", "URL_TUNNEL", "URL_SHORTENER"}
        for u in lookalikes:
            with self.subTest(u=u):
                self.assertFalse(codes(security.scan_url(u)) & bad, u)

    def test_uuid_note(self):
        r = security.scan_url("https://webhook.site/33cf3d8c-c135-4684-9caa-e68e328ed725/x")
        msg = next(f.message for f in r.findings if f.code == "URL_REQUEST_LOGGER")
        self.assertIn("per-recipient", msg)
        r2 = security.scan_url("https://webhook.site/")
        msg2 = next(f.message for f in r2.findings if f.code == "URL_REQUEST_LOGGER")
        self.assertNotIn("per-recipient", msg2)

    def test_host_matcher_unit(self):
        m = security.host_matches_domain
        self.assertTrue(m("webhook.site", "webhook.site"))
        self.assertTrue(m("A.Webhook.Site.", "webhook.site"))
        self.assertFalse(m("notwebhook.site", "webhook.site"))
        self.assertFalse(m("webhook.site.example.com", "webhook.site"))
        self.assertFalse(m("", "webhook.site"))


class TestTunnelsAndShorteners(NoNetwork):
    def test_tunnels_warn(self):
        for u in ("https://abcd-12-34.ngrok-free.app/", "https://abc.ngrok.io/", "https://abc.ngrok.app/",
                  "https://random-words.trycloudflare.com/", "https://xyz.loca.lt/", "https://xyz.localtunnel.me/",
                  "https://xyz.serveo.net/", "https://xyz.localhost.run/"):
            with self.subTest(u=u):
                r = security.scan_url(u)
                self.assertEqual(r.verdict, "WARN", u)
                self.assertIn("URL_TUNNEL", codes(r), u)

    def test_shorteners_warn(self):
        for u in ("https://bit.ly/3abc", "https://tinyurl.com/abc", "https://t.co/abc", "https://is.gd/abc",
                  "https://cutt.ly/abc", "https://rebrand.ly/abc"):
            with self.subTest(u=u):
                r = security.scan_url(u)
                self.assertEqual(r.verdict, "WARN", u)
                self.assertIn("URL_SHORTENER", codes(r), u)

    def test_legit_still_passes(self):
        for u in ("https://app.uniswap.org/", "https://metamask.io/", "https://www.kraken.com"):
            self.assertEqual(security.scan_url(u).verdict, "PASS", u)


class TestSharedThroughUniversal(NoNetwork):
    def test_universal_blocks_logger_and_card_shows_it(self):
        res = universal.universal_scan("https://webhook.site/03d269a3-cd28-4552-bed3-d01b3a1e8a37/y")
        self.assertEqual(res["verdict"], "BLOCK")
        self.assertIn("URL_REQUEST_LOGGER", {f["code"] for f in res["findings"]})
        self.assertIn("request inspector", res["share_card"])
        self.assertEqual(res["version"], "1.7.1")

    def test_universal_tunnel_warn(self):
        self.assertEqual(universal.universal_scan("https://abc.ngrok-free.app/")["verdict"], "WARN")

    def _cli(self, *args):
        env = dict(os.environ)
        return subprocess.run([sys.executable, os.path.join(ROOT, "guard.py"), *args], cwd=ROOT,
                              capture_output=True, text=True, timeout=60, env=env)

    def test_cli_scan_url_and_check(self):
        p = self._cli("scan-url", "https://webhook.site/33cf3d8c-c135-4684-9caa-e68e328ed725/x", "--json")
        self.assertEqual(json.loads(p.stdout)["verdict"], "BLOCK")
        self.assertEqual(p.returncode, 2)
        p = self._cli("check", "https://webhook.site/03d269a3-cd28-4552-bed3-d01b3a1e8a37/y", "--json")
        d = json.loads(p.stdout)
        self.assertEqual(d["verdict"], "BLOCK")
        self.assertIn("URL_REQUEST_LOGGER", {f["code"] for f in d["findings"]})


if __name__ == "__main__":
    unittest.main()
